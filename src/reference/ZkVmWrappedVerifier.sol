// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {IERC165, AssuranceClass, IInferenceVerifier, InferenceClaim, InferenceClaims} from "../VerifiableInference.sol";
import {IProofBackend, callProofBackend, readProofGasLimit} from "./IProofBackend.sol";

/// @title ZkVmWrappedVerifier
/// @notice Adapter wrapping a succinct zkVM proof of an offchain inference verifier execution, for claims bound to one
///         action.
/// @dev The guest commits `abi.encode(claimDigest)` with a context it hashed in. `evidence = abi.encode(bytes32
///      modelCommitment, bytes32 inputCommitment, bytes32 outputCommitment, bytes32 policyCommitment, address consumer,
///      bytes32 actionId, bytes proofBytes)`. The adapter rebuilds the digest with `context = actionContext(consumer,
///      actionId)`, which uses `block.chainid`, and fails unless it equals `claimDigest`. A claim with a zero context, a
///      context from another chain, or any context not built by `actionContext` therefore never verifies, and a proof
///      for one action, consumer or chain cannot verify another. The fields in `evidence` only add checks: each must
///      agree with the caller's `claimDigest`, which the proof fixes. For content-addressed claims (`context == 0`),
///      use a verifier whose guest commits the claim fields themselves rather than a digest. The proof goes to a
///      pinned `IProofBackend`, so the contract holds no proving-system logic. It forwards at most `proofGasLimit`
///      gas (declared by the backend and read once at deployment), so a malformed proof costs the caller a bounded
///      amount, and reverts with `InsufficientProofGas` when a failed call may have been starved of gas.
contract ZkVmWrappedVerifier is IInferenceVerifier {
    /// @notice Pinned proof backend (one adapter for one vendor verifier version).
    IProofBackend public immutable backend;
    /// @notice Pinned identifier of the guest program that commits `abi.encode(claimDigest)`.
    bytes32 public immutable programId;
    /// @notice Gas forwarded to the backend, as `backend.maxVerifyGas()` declared at deployment.
    uint256 public immutable proofGasLimit;

    error ZeroAddress();

    constructor(IProofBackend backend_, bytes32 programId_) {
        if (address(backend_) == address(0)) revert ZeroAddress();
        backend = backend_;
        programId = programId_;
        proofGasLimit = readProofGasLimit(backend_);
    }

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IInferenceVerifier).interfaceId;
    }

    /// @inheritdoc IInferenceVerifier
    function supportedAssuranceClasses() external pure override returns (uint8) {
        return uint8(1) << uint8(AssuranceClass.WrappedValidityProof);
    }

    /// @inheritdoc IInferenceVerifier
    function verifyInference(bytes32 claimDigest, bytes calldata evidence)
        external
        view
        override
        returns (bool valid, AssuranceClass assurance)
    {
        // Seven head words (four claim fields, consumer, action ID, proof offset) plus the proof length word.
        if (evidence.length < 256) return (false, AssuranceClass.Unverified);
        (
            bytes32 modelCommitment,
            bytes32 inputCommitment,
            bytes32 outputCommitment,
            bytes32 policyCommitment,
            address consumer,
            bytes32 actionId,
            bytes memory proofBytes
        ) = abi.decode(evidence, (bytes32, bytes32, bytes32, bytes32, address, bytes32, bytes));

        bytes32 rebuilt = InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: modelCommitment,
                inputCommitment: inputCommitment,
                outputCommitment: outputCommitment,
                policyCommitment: policyCommitment,
                context: InferenceClaims.actionContext(consumer, actionId)
            })
        );
        if (rebuilt != claimDigest) return (false, AssuranceClass.Unverified);
        bytes memory data = abi.encodeCall(IProofBackend.verify, (programId, abi.encode(claimDigest), proofBytes));
        return callProofBackend(backend, proofGasLimit, data)
            ? (true, AssuranceClass.WrappedValidityProof)
            : (false, AssuranceClass.Unverified);
    }
}
