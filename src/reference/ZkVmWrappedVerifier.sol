// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {IERC165, AssuranceClass, IInferenceVerifier} from "../VerifiableInference.sol";

/// @title IZkVmVerifierGateway
/// @notice Minimal external zkVM Groth16 or Plonk gateway interface (reverts on invalid proof).
interface IZkVmVerifierGateway {
    /// @notice Verifies a zkVM proof for `programVKey` and `publicValues`, reverting if invalid.
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view;
}

/// @title ZkVmWrappedVerifier
/// @notice Adapter wrapping a succinct zkVM proof of an offchain inference verifier execution.
contract ZkVmWrappedVerifier is IInferenceVerifier {
    /// @notice Underlying zkVM verification gateway contract.
    IZkVmVerifierGateway public immutable gateway;
    /// @notice Pinned verification key for the guest verifier program.
    bytes32 public immutable guestProgramVKey;
    /// @notice Pinned 4-byte verifier selector that must prefix the proof, or zero when `gateway` is a single
    ///         immutable verifier version. Set it whenever `gateway` routes proofs by selector (such as an SP1 or
    ///         RISC Zero gateway), so neither the prover nor the gateway owner can pick another verifier version.
    bytes4 public immutable proofSelector;

    error ZeroAddress();

    constructor(IZkVmVerifierGateway gateway_, bytes32 guestProgramVKey_, bytes4 proofSelector_) {
        if (address(gateway_) == address(0)) revert ZeroAddress();
        gateway = gateway_;
        guestProgramVKey = guestProgramVKey_;
        proofSelector = proofSelector_;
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
        if (proofSelector != bytes4(0) && (evidence.length < 4 || bytes4(evidence[:4]) != proofSelector)) {
            return (false, AssuranceClass.Unverified);
        }
        try gateway.verifyProof(guestProgramVKey, abi.encode(claimDigest), evidence) {
            return (true, AssuranceClass.WrappedValidityProof);
        } catch {
            return (false, AssuranceClass.Unverified);
        }
    }
}
