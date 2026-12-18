// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {IERC165, AssuranceClass, InferenceClaim, InferenceClaims, IInferenceVerifier} from "../VerifiableInference.sol";
import {IProofBackend, callProofBackend, readProofGasLimit} from "./IProofBackend.sol";

/// @title NativeValuesZkVmVerifier
/// @notice Adapter for zkVM guests that commit their own native public values instead of `claimDigest`
///         (ERC-8551 `IInferenceVerifier` rule 4).
/// @dev `evidence = abi.encode(bytes publicValues, bytes32 context, bytes proofBytes)`. The reference guest layout is
///      `publicValues = abi.encode(nativeModelCommitment, nativePolicyCommitment, inputCommitment, outputCommitment)`,
///      where the guest computes `inputCommitment` from the input it checked and `outputCommitment` over the full
///      canonical output bytes (binding its length). Guests with another layout override `_claimFieldsFromPublicValues`.
///      `modelCommitment` and `policyCommitment` are pinned at deployment and never read from `evidence`; the
///      recommended form is `keccak256(abi.encode(systemId, innerVerifierCommitment, nativeModelCommitment,
///      pinnedFilesHash))`. `context` comes from `evidence`, which the proof does not cover, so the adapter accepts only
///      `context == 0` (content-addressed claims). Action-bound claims must bind the action inside `inputCommitment`
///      or use `ZkVmWrappedVerifier`. `IProofBackend` requires every adapter to bind `publicValues` without unchecked
///      `mod r` reduction (a hash with at least 253 bits, or limbs below r). The proof goes to a pinned `IProofBackend`, which applies any
///      hashing its vendor verifier needs. Forwards at most `proofGasLimit` gas (declared by the backend) and reverts
///      with `InsufficientProofGas` when a failed call may have been starved of gas (see `ZkVmWrappedVerifier`).
contract NativeValuesZkVmVerifier is IInferenceVerifier {
    /// @notice Pinned proof backend (one adapter for one vendor verifier version).
    IProofBackend public immutable backend;
    /// @notice Pinned identifier of the guest program.
    bytes32 public immutable programId;
    /// @notice Gas forwarded to the backend, as `backend.maxVerifyGas()` declared at deployment.
    uint256 public immutable proofGasLimit;
    /// @notice Pinned ERC-8551 `modelCommitment` covering every file the inner verifier reads.
    bytes32 public immutable modelCommitment;
    /// @notice Pinned ERC-8551 `policyCommitment` covering every parameter the inner verifier checks.
    bytes32 public immutable policyCommitment;
    /// @notice Native model commitment the guest must report in its public values.
    bytes32 public immutable nativeModelCommitment;
    /// @notice Native policy commitment the guest must report in its public values.
    bytes32 public immutable nativePolicyCommitment;

    error ZeroAddress();

    constructor(
        IProofBackend backend_,
        bytes32 programId_,
        bytes32 modelCommitment_,
        bytes32 policyCommitment_,
        bytes32 nativeModelCommitment_,
        bytes32 nativePolicyCommitment_
    ) {
        if (address(backend_) == address(0)) revert ZeroAddress();
        backend = backend_;
        programId = programId_;
        proofGasLimit = readProofGasLimit(backend_);
        modelCommitment = modelCommitment_;
        policyCommitment = policyCommitment_;
        nativeModelCommitment = nativeModelCommitment_;
        nativePolicyCommitment = nativePolicyCommitment_;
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
        (bytes memory publicValues, bytes32 context, bytes memory proofBytes) =
            abi.decode(evidence, (bytes, bytes32, bytes));
        // The proof does not cover `context`, so a non-zero one would look action-bound without being bound.
        if (context != bytes32(0)) return (false, AssuranceClass.Unverified);

        (bool pinned, bytes32 inputCommitment, bytes32 outputCommitment) = _claimFieldsFromPublicValues(publicValues);
        if (!pinned) return (false, AssuranceClass.Unverified);

        bytes32 rebuilt = InferenceClaims.hashClaim(
            InferenceClaim({
                modelCommitment: modelCommitment,
                inputCommitment: inputCommitment,
                outputCommitment: outputCommitment,
                policyCommitment: policyCommitment,
                context: context
            })
        );
        if (rebuilt != claimDigest) return (false, AssuranceClass.Unverified);

        bytes memory data = abi.encodeCall(IProofBackend.verify, (programId, publicValues, proofBytes));
        return callProofBackend(backend, proofGasLimit, data)
            ? (true, AssuranceClass.WrappedValidityProof)
            : (false, AssuranceClass.Unverified);
    }

    /// @notice Decodes the guest's native public values, checks native model and policy against the pins, and returns
    ///         the claim fields the guest computed.
    /// @return pinned True if the native model and policy commitments equal the pinned values.
    function _claimFieldsFromPublicValues(bytes memory publicValues)
        internal
        view
        virtual
        returns (bool pinned, bytes32 inputCommitment, bytes32 outputCommitment)
    {
        if (publicValues.length != 128) return (false, bytes32(0), bytes32(0));
        bytes32 nativeModel;
        bytes32 nativePolicy;
        (nativeModel, nativePolicy, inputCommitment, outputCommitment) =
            abi.decode(publicValues, (bytes32, bytes32, bytes32, bytes32));
        pinned = nativeModel == nativeModelCommitment && nativePolicy == nativePolicyCommitment;
    }
}
