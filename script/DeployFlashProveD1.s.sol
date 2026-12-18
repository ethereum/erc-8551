// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {AssuranceClass, IInferenceVerifier, InferenceClaim, InferenceClaims} from "../src/VerifiableInference.sol";
import {Sp1Backend, ISP1VersionedVerifier} from "../src/reference/backends/Sp1Backend.sol";
import {NativeValuesZkVmVerifier} from "../src/reference/NativeValuesZkVmVerifier.sol";
import {InferenceVerifierRouter} from "../src/reference/InferenceVerifierRouter.sol";

/// @dev SP1 pins shared by both D1 deploy scripts, so the content-only and action-bound routes use the same verifier
///      version (deployments/11155111.json).
ISP1VersionedVerifier constant D1_SP1_VERIFIER = ISP1VersionedVerifier(0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2);
/// @dev Selector of SP1's v6.1.0 Groth16 verifier.
bytes4 constant D1_SP1_SELECTOR = 0x4388a21c;
/// @dev Gas the verifiers forward to `Sp1Backend`.
uint256 constant D1_SP1_PROOF_GAS = 1_000_000;

/// @dev Forge cheatcodes used by the script (the repository has no forge-std).
interface IScriptCheats {
    function startBroadcast() external;
    function stopBroadcast() external;
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
}

/// @title VerifiedClaimLog
/// @notice Demonstration consumer: records a claim only if its pinned verifier accepts it in this transaction. It
///         gates nothing; it exists so that a successful `verifyInference` call leaves a transaction and an event
///         on-chain. Anyone can call `record`, so readers should check that `verifier` is the one they trust.
contract VerifiedClaimLog {
    /// @notice The only verifier this log asks, fixed at deployment.
    IInferenceVerifier public immutable verifier;

    /// @notice Emitted when `verifier` accepted `claimDigest` with `assurance`.
    event ClaimVerified(address indexed verifier, bytes32 indexed claimDigest, AssuranceClass assurance);

    /// @notice The verifier rejected the claim, or reported `Unverified`.
    error ClaimRejected(address verifier, bytes32 claimDigest);
    /// @notice The verifier address is zero.
    error ZeroVerifier();

    /// @param verifier_ ERC-8551 verifier this log asks.
    constructor(IInferenceVerifier verifier_) {
        if (address(verifier_) == address(0)) revert ZeroVerifier();
        verifier = verifier_;
    }

    /// @notice Calls `verifier.verifyInference` and emits `ClaimVerified` if it returns true with a real class.
    /// @param claimDigest ERC-8551 claim digest.
    /// @param evidence Evidence in the verifier's format.
    /// @return assurance Assurance class the verifier reported.
    function record(bytes32 claimDigest, bytes calldata evidence) external returns (AssuranceClass assurance) {
        bool valid;
        (valid, assurance) = verifier.verifyInference(claimDigest, evidence);
        if (!valid || assurance == AssuranceClass.Unverified) revert ClaimRejected(address(verifier), claimDigest);
        emit ClaimVerified(address(verifier), claimDigest, assurance);
    }
}

/// @title DeployFlashProveD1
/// @notice Deploys `InferenceVerifierRouter` (owned by the broadcasting account), registers a
///         `NativeValuesZkVmVerifier` pinned to the VIAG FlashProve aggregation guest as the route for the FlashProve
///         D1 model, deploys `VerifiedClaimLog`, and records the Sekisho Sepolia D1 claim through the router.
/// @dev Run with `--sender <address of --account>` so the router owner and the broadcaster are the same account.
///      Needs the fixtures in test-fork/fixtures/ (test-fork/README.md). Values are derived and checked in
///      test-fork/FlashProveD1.fork.t.sol; deployments/11155111.json holds the soundness descriptors.
contract DeployFlashProveD1 {
    IScriptCheats internal constant VM = IScriptCheats(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    /// @dev Foundry's default script sender, used when no `--sender` is given.
    address internal constant FOUNDRY_DEFAULT_SENDER = 0x1804c8AB1F12E6bbf3894d4083f33e07309d1f38;

    /// @notice SP1 Groth16 verifier v6.1.0 on Sepolia, pinned directly rather than through SP1's owner-managed gateway.
    ISP1VersionedVerifier public constant SP1_VERIFIER = D1_SP1_VERIFIER;
    /// @notice Selector of SP1's v6.1.0 Groth16 verifier, pinned in `Sp1Backend`.
    bytes4 public constant SP1_SELECTOR = D1_SP1_SELECTOR;
    /// @notice Gas the verifiers forward to `Sp1Backend`. One valid D1 check through the backend uses about a quarter
    ///         of it (deployments/11155111.json).
    uint256 public constant SP1_PROOF_GAS = D1_SP1_PROOF_GAS;
    /// @notice Program key of the default (native values) guest build.
    bytes32 public constant NATIVE_VKEY = 0x001c9499171bcbf7334bc33989de172be81b678d1d39ca0af40a5294fe25436b;
    /// @notice Pinned ERC-8551 modelCommitment (FlashProve, cpv.elf, Maverick commitment ID, ivk files).
    bytes32 public constant MODEL = 0x8d929155f5a0cea470b0fa5ed90b3c45e276a8e11048b1b2fe312402f2f31a56;
    /// @notice Pinned ERC-8551 policyCommitment (configuration files and exact-match rules).
    bytes32 public constant POLICY = 0x5408c13f4a3819f1219d50f8ad4a90567b1ab124e1a9058c3e2aa73466734963;

    error SenderNotSet();

    /// @notice Deploys the shared `Sp1Backend`, registers the FlashProve route, and records D1; returns the four
    ///         deployed addresses.
    function run() external returns (address backend, address router, address native, address log) {
        if (msg.sender == FOUNDRY_DEFAULT_SENDER) revert SenderNotSet();
        bytes memory publicValues =
            VM.parseJsonBytes(VM.readFile("test-fork/fixtures/d1-native.json"), ".public_values");
        bytes memory nativeProof = VM.parseJsonBytes(VM.readFile("test-fork/fixtures/d1-native.json"), ".proof");
        (,, bytes32 input, bytes32 output) = abi.decode(publicValues, (bytes32, bytes32, bytes32, bytes32));
        InferenceClaim memory claim = InferenceClaim({
            modelCommitment: MODEL,
            inputCommitment: input,
            outputCommitment: output,
            policyCommitment: POLICY,
            context: bytes32(0)
        });
        bytes32 digest = InferenceClaims.hashClaim(claim);

        VM.startBroadcast();
        Sp1Backend b = new Sp1Backend(SP1_VERIFIER, SP1_SELECTOR, SP1_PROOF_GAS);
        InferenceVerifierRouter r = new InferenceVerifierRouter(msg.sender);
        NativeValuesZkVmVerifier nv = new NativeValuesZkVmVerifier(b, NATIVE_VKEY, MODEL, POLICY, MODEL, POLICY);
        r.registerRoute(MODEL, nv);
        VerifiedClaimLog claimLog = new VerifiedClaimLog(r);
        claimLog.record(digest, abi.encode(claim, abi.encode(publicValues, bytes32(0), nativeProof)));
        VM.stopBroadcast();
        return (address(b), address(r), address(nv), address(claimLog));
    }
}
