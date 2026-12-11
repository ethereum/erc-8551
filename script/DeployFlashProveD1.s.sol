// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {AssuranceClass, IInferenceVerifier, InferenceClaim, InferenceClaims} from "../src/VerifiableInference.sol";
import {IZkVmVerifierGateway, ZkVmWrappedVerifier} from "../src/reference/ZkVmWrappedVerifier.sol";
import {NativeValuesZkVmVerifier} from "../src/reference/NativeValuesZkVmVerifier.sol";

/// @dev Forge cheatcodes used by the script (the repository has no forge-std).
interface IScriptCheats {
    function startBroadcast() external;
    function stopBroadcast() external;
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
}

/// @title VerifiedClaimLog
/// @notice Demonstration consumer: records a claim only if a verifier accepts it in this transaction. It gates
///         nothing; it exists so that a successful `verifyInference` call leaves a transaction and an event on-chain.
contract VerifiedClaimLog {
    /// @notice Emitted when `verifier` accepted `claimDigest` with `assurance`.
    event ClaimVerified(address indexed verifier, bytes32 indexed claimDigest, AssuranceClass assurance);

    /// @notice The verifier rejected the claim.
    error ClaimRejected(address verifier, bytes32 claimDigest);

    /// @notice Calls `verifier.verifyInference` and emits `ClaimVerified` if it returns true.
    /// @param verifier ERC-8551 verifier to ask.
    /// @param claimDigest ERC-8551 claim digest.
    /// @param evidence Evidence in the verifier's format.
    /// @return assurance Assurance class the verifier reported.
    function record(IInferenceVerifier verifier, bytes32 claimDigest, bytes calldata evidence)
        external
        returns (AssuranceClass assurance)
    {
        bool valid;
        (valid, assurance) = verifier.verifyInference(claimDigest, evidence);
        if (!valid) revert ClaimRejected(address(verifier), claimDigest);
        emit ClaimVerified(address(verifier), claimDigest, assurance);
    }
}

/// @title DeployFlashProveD1
/// @notice Deploys the two zkVM reference verifiers pinned to the VIAG FlashProve aggregation guest, plus
///         `VerifiedClaimLog`, and records the Sekisho Sepolia D1 claim through each verifier.
/// @dev Needs the fixtures in test-fork/fixtures/ (test-fork/README.md). Values are derived and checked in
///      test-fork/FlashProveD1.fork.t.sol; deployments/11155111.json holds the soundness descriptors.
contract DeployFlashProveD1 {
    IScriptCheats internal constant VM = IScriptCheats(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    /// @notice SP1 verifier gateway on Sepolia.
    IZkVmVerifierGateway public constant SP1_GATEWAY = IZkVmVerifierGateway(0x397A5f7f3dBd538f23DE225B51f532c34448dA9B);
    /// @notice Selector of SP1's v6.1.0 Groth16 verifier route, pinned in both verifiers.
    bytes4 public constant SP1_SELECTOR = 0x4388a21c;
    /// @notice Program key of the default (native values) guest build.
    bytes32 public constant NATIVE_VKEY = 0x001c9499171bcbf7334bc33989de172be81b678d1d39ca0af40a5294fe25436b;
    /// @notice Program key of the `wrapped-digest` guest build.
    bytes32 public constant WRAPPED_VKEY = 0x00497069301beb67bbd4ae8017e3cdf76cfd2d87fb91d60d4959137ab45329ce;
    /// @notice Pinned ERC-8551 modelCommitment (FlashProve, cpv.elf, Maverick commitment ID, ivk files).
    bytes32 public constant MODEL = 0x8d929155f5a0cea470b0fa5ed90b3c45e276a8e11048b1b2fe312402f2f31a56;
    /// @notice Pinned ERC-8551 policyCommitment (configuration files and exact-match rules).
    bytes32 public constant POLICY = 0x5408c13f4a3819f1219d50f8ad4a90567b1ab124e1a9058c3e2aa73466734963;

    /// @notice Deploys and records; returns the three deployed addresses.
    function run() external returns (address native, address wrapped, address log) {
        bytes memory publicValues =
            VM.parseJsonBytes(VM.readFile("test-fork/fixtures/d1-native.json"), ".public_values");
        bytes memory nativeProof = VM.parseJsonBytes(VM.readFile("test-fork/fixtures/d1-native.json"), ".proof");
        bytes memory wrappedProof = VM.parseJsonBytes(VM.readFile("test-fork/fixtures/d1-wrapped.json"), ".proof");
        (,, bytes32 input, bytes32 output) = abi.decode(publicValues, (bytes32, bytes32, bytes32, bytes32));
        bytes32 digest = InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: MODEL,
                inputCommitment: input,
                outputCommitment: output,
                policyCommitment: POLICY,
                context: bytes32(0)
            })
        );

        VM.startBroadcast();
        NativeValuesZkVmVerifier nv =
            new NativeValuesZkVmVerifier(SP1_GATEWAY, NATIVE_VKEY, SP1_SELECTOR, MODEL, POLICY, MODEL, POLICY);
        ZkVmWrappedVerifier wv = new ZkVmWrappedVerifier(SP1_GATEWAY, WRAPPED_VKEY, SP1_SELECTOR);
        VerifiedClaimLog claimLog = new VerifiedClaimLog();
        claimLog.record(nv, digest, abi.encode(publicValues, bytes32(0), nativeProof));
        claimLog.record(wv, digest, wrappedProof);
        VM.stopBroadcast();
        return (address(nv), address(wv), address(claimLog));
    }
}
