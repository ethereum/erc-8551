// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {AssuranceClass, IInferenceVerifier, InferenceClaim, InferenceClaims} from "../src/VerifiableInference.sol";
import {ZkVmWrappedVerifier} from "../src/reference/ZkVmWrappedVerifier.sol";
import {Sp1Backend} from "../src/reference/backends/Sp1Backend.sol";
import {D1_SP1_VERIFIER, D1_SP1_SELECTOR, D1_SP1_PROOF_GAS} from "./DeployFlashProveD1.s.sol";
import {InferenceVerifierRouter} from "../src/reference/InferenceVerifierRouter.sol";

/// @dev Forge cheatcodes used by the script (the repository has no forge-std).
interface IActionScriptCheats {
    function startBroadcast() external;
    function stopBroadcast() external;
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
}

/// @title ActionClaimLog
/// @notice Demonstration consumer for action-bound claims. It builds `context = actionContext(address(this),
///         actionId)` itself, asks its pinned verifier, and records each action ID at most once. A proof made for
///         another action, another consumer or another chain therefore never records here.
/// @dev It gates nothing. Model, input, output and policy are taken from the caller, so it shows the action binding
///      only; a real consumer would also fix those from its own state. Anyone can call `record`.
contract ActionClaimLog {
    /// @notice The only verifier this log asks, fixed at deployment.
    IInferenceVerifier public immutable verifier;
    /// @notice True once an action ID has been recorded.
    mapping(bytes32 => bool) public recorded;

    /// @notice Emitted when `verifier` accepted the claim for `actionId` with `assurance`.
    event ActionClaimVerified(bytes32 indexed actionId, bytes32 indexed claimDigest, AssuranceClass assurance);

    /// @notice The verifier address is zero.
    error ZeroVerifier();
    /// @notice `actionId` was already recorded.
    error ActionAlreadyRecorded(bytes32 actionId);
    /// @notice The verifier rejected the claim, or reported `Unverified`.
    error ClaimRejected(bytes32 actionId, bytes32 claimDigest);

    /// @param verifier_ ERC-8551 verifier this log asks.
    constructor(IInferenceVerifier verifier_) {
        if (address(verifier_) == address(0)) revert ZeroVerifier();
        verifier = verifier_;
    }

    /// @notice Context this log uses for `actionId`: `actionContext(address(this), actionId)`.
    function contextOf(bytes32 actionId) public view returns (bytes32) {
        return InferenceClaims.actionContext(address(this), actionId);
    }

    /// @notice Claim digest this log asks its verifier about for `actionId` and the given claim fields.
    function claimDigestFor(bytes32 actionId, bytes32 model, bytes32 input, bytes32 output, bytes32 policy)
        public
        view
        returns (bytes32)
    {
        return InferenceClaims.hashClaim(InferenceClaim(model, input, output, policy, contextOf(actionId)));
    }

    /// @notice Records the claim for `actionId` if the pinned verifier accepts it with a real assurance class.
    /// @param actionId Action the claim is for; recorded at most once.
    /// @param model ERC-8551 model commitment.
    /// @param input ERC-8551 input commitment.
    /// @param output ERC-8551 output commitment.
    /// @param policy ERC-8551 policy commitment.
    /// @param evidence Evidence in the pinned verifier's format.
    /// @return assurance Assurance class the verifier reported.
    function record(
        bytes32 actionId,
        bytes32 model,
        bytes32 input,
        bytes32 output,
        bytes32 policy,
        bytes calldata evidence
    ) external returns (AssuranceClass assurance) {
        if (recorded[actionId]) revert ActionAlreadyRecorded(actionId);
        bytes32 digest = claimDigestFor(actionId, model, input, output, policy);
        bool valid;
        (valid, assurance) = verifier.verifyInference(digest, evidence);
        if (!valid || assurance == AssuranceClass.Unverified) revert ClaimRejected(actionId, digest);
        recorded[actionId] = true;
        emit ActionClaimVerified(actionId, digest, assurance);
    }
}

/// @title DeployActionBoundD1
/// @notice Two steps around one GPU run. `deploy()` deploys an `Sp1Backend` pinned to SP1 Groth16 v6.1.0 (the
///         same pins as `DeployFlashProveD1`), an `InferenceVerifierRouter` (owned by the broadcaster), a
///         `ZkVmWrappedVerifier` on that backend pinned to the wrapped-digest guest as the route for the FlashProve D1
///         model, and an `ActionClaimLog` pinned to that router; it returns the context to prove for `ACTION_ID`. After the wrapper
///         has proved with `--extra <that context>`, `record(log)` records the D1 claim for `ACTION_ID` through the
///         router.
/// @dev A model has one route per router, so this router is separate from the content-only router of
///      `DeployFlashProveD1`. Needs test-fork/fixtures/d1-native.json (for the input and output commitments) and
///      test-fork/fixtures/d1-wrapped-action.json (the action-bound proof). Run both steps with the same `--sender`.
contract DeployActionBoundD1 {
    IActionScriptCheats internal constant VM = IActionScriptCheats(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    /// @dev Foundry's default script sender, used when no `--sender` is given.
    address internal constant FOUNDRY_DEFAULT_SENDER = 0x1804c8AB1F12E6bbf3894d4083f33e07309d1f38;

    /// @notice Program key of the `wrapped-digest` guest build.
    bytes32 public constant WRAPPED_VKEY = 0x00497069301beb67bbd4ae8017e3cdf76cfd2d87fb91d60d4959137ab45329ce;
    /// @notice Pinned ERC-8551 modelCommitment (FlashProve, cpv.elf, Maverick commitment ID, ivk files).
    bytes32 public constant MODEL = 0x8d929155f5a0cea470b0fa5ed90b3c45e276a8e11048b1b2fe312402f2f31a56;
    /// @notice Pinned ERC-8551 policyCommitment (configuration files and exact-match rules).
    bytes32 public constant POLICY = 0x5408c13f4a3819f1219d50f8ad4a90567b1ab124e1a9058c3e2aa73466734963;
    /// @notice Action ID the demonstration proof is made for.
    bytes32 public constant ACTION_ID = bytes32(uint256(1));

    error SenderNotSet();
    /// @notice The proof fixture was made for another context than this log's.
    error FixtureContextMismatch(bytes32 fixtureContext, bytes32 logContext);

    /// @notice Deploys the backend, the router, the wrapped verifier and its route, and the log.
    /// @dev The backend is deployed here, never passed in, so the set-once route can only use the SP1 verifier
    ///      version the soundness descriptor names.
    /// @return backend `Sp1Backend` address.
    /// @return router Router address.
    /// @return wrapped Wrapped verifier address.
    /// @return log `ActionClaimLog` address.
    /// @return context Context to pass to the wrapper as `--extra` for `ACTION_ID`.
    function deploy()
        external
        returns (address backend, address router, address wrapped, address log, bytes32 context)
    {
        if (msg.sender == FOUNDRY_DEFAULT_SENDER) {
            revert SenderNotSet();
        }
        VM.startBroadcast();
        Sp1Backend b = new Sp1Backend(D1_SP1_VERIFIER, D1_SP1_SELECTOR, D1_SP1_PROOF_GAS);
        InferenceVerifierRouter r = new InferenceVerifierRouter(msg.sender);
        ZkVmWrappedVerifier wv = new ZkVmWrappedVerifier(b, WRAPPED_VKEY);
        r.registerRoute(MODEL, wv);
        ActionClaimLog l = new ActionClaimLog(r);
        VM.stopBroadcast();
        return (address(b), address(r), address(wv), address(l), l.contextOf(ACTION_ID));
    }

    /// @notice Records the D1 claim for `ACTION_ID` in `log`, through the router `log` is pinned to.
    /// @param log `ActionClaimLog` returned by `deploy()`.
    /// @return digest Claim digest recorded.
    function record(ActionClaimLog log) external returns (bytes32 digest) {
        if (msg.sender == FOUNDRY_DEFAULT_SENDER) revert SenderNotSet();
        (InferenceClaim memory claim, bytes memory proof) = _claimAndProof(log);
        digest = InferenceClaims.hashClaim(claim);
        bytes memory sub =
            abi.encode(MODEL, claim.inputCommitment, claim.outputCommitment, POLICY, address(log), ACTION_ID, proof);
        VM.startBroadcast();
        log.record(ACTION_ID, MODEL, claim.inputCommitment, claim.outputCommitment, POLICY, abi.encode(claim, sub));
        VM.stopBroadcast();
    }

    /// @dev Reads the fixtures and builds the claim `log` asks about for `ACTION_ID`.
    function _claimAndProof(ActionClaimLog log) private view returns (InferenceClaim memory, bytes memory) {
        string memory w = VM.readFile("test-fork/fixtures/d1-wrapped-action.json");
        bytes32 fixtureContext = VM.parseJsonBytes32(w, ".extra[0]");
        if (fixtureContext != log.contextOf(ACTION_ID)) {
            revert FixtureContextMismatch(fixtureContext, log.contextOf(ACTION_ID));
        }
        bytes memory publicValues =
            VM.parseJsonBytes(VM.readFile("test-fork/fixtures/d1-native.json"), ".public_values");
        (,, bytes32 input, bytes32 output) = abi.decode(publicValues, (bytes32, bytes32, bytes32, bytes32));
        return (InferenceClaim(MODEL, input, output, POLICY, fixtureContext), VM.parseJsonBytes(w, ".proof"));
    }
}
