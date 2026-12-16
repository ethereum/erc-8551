// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {IERC165, AssuranceClass, InferenceClaim, InferenceClaims, IInferenceVerifier} from "../VerifiableInference.sol";
import {IZkVmVerifierGateway, callZkVmGateway} from "./ZkVmWrappedVerifier.sol";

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
///      or use `ZkVmWrappedVerifier`. The gateway hashes `publicValues` into its own public input, so `claimDigest`
///      never enters a scalar field unchecked. Forwards at most `ZKVM_PROOF_GAS_LIMIT` gas to the gateway and reverts
///      with `InsufficientProofGas` when a failed call may have been starved of gas (see `ZkVmWrappedVerifier`).
contract NativeValuesZkVmVerifier is IInferenceVerifier {
    /// @notice Underlying zkVM verification gateway contract.
    IZkVmVerifierGateway public immutable gateway;
    /// @notice Pinned verification key of the guest program.
    bytes32 public immutable programVKey;
    /// @notice Pinned 4-byte verifier selector that must prefix every proof. It is never zero, so neither the prover
    ///         nor the owner of a routing gateway (such as SP1's or RISC Zero's) can pick another verifier version.
    bytes4 public immutable proofSelector;
    /// @notice Pinned ERC-8551 `modelCommitment` covering every file the inner verifier reads.
    bytes32 public immutable modelCommitment;
    /// @notice Pinned ERC-8551 `policyCommitment` covering every parameter the inner verifier checks.
    bytes32 public immutable policyCommitment;
    /// @notice Native model commitment the guest must report in its public values.
    bytes32 public immutable nativeModelCommitment;
    /// @notice Native policy commitment the guest must report in its public values.
    bytes32 public immutable nativePolicyCommitment;

    error ZeroAddress();
    error ZeroProofSelector();

    constructor(
        IZkVmVerifierGateway gateway_,
        bytes32 programVKey_,
        bytes4 proofSelector_,
        bytes32 modelCommitment_,
        bytes32 policyCommitment_,
        bytes32 nativeModelCommitment_,
        bytes32 nativePolicyCommitment_
    ) {
        if (address(gateway_) == address(0)) revert ZeroAddress();
        if (proofSelector_ == bytes4(0)) revert ZeroProofSelector();
        gateway = gateway_;
        programVKey = programVKey_;
        proofSelector = proofSelector_;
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
        if (proofBytes.length < 4 || bytes4(proofBytes) != proofSelector) {
            return (false, AssuranceClass.Unverified);
        }

        bytes memory data = abi.encodeCall(IZkVmVerifierGateway.verifyProof, (programVKey, publicValues, proofBytes));
        return callZkVmGateway(gateway, data)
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
