// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {IERC165, AssuranceClass, IInferenceVerifier} from "../VerifiableInference.sol";

/// @title IZkVmVerifierGateway
/// @notice Minimal external zkVM Groth16 or Plonk gateway interface (reverts on invalid proof).
interface IZkVmVerifierGateway {
    /// @notice Verifies a zkVM proof for `programVKey` and `publicValues`, reverting if invalid.
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view;
}

/// @dev Gas forwarded to `IZkVmVerifierGateway.verifyProof`. SP1 v6 Groth16 verification costs about 220,000 gas on
///      Sepolia; a malformed proof can consume all gas forwarded to it.
uint256 constant ZKVM_PROOF_GAS_LIMIT = 1_000_000;

/// @notice The caller left too little gas to forward `ZKVM_PROOF_GAS_LIMIT` to the gateway.
error InsufficientProofGas();

/// @dev Called after a failed gateway call, with `gasBefore = gasleft()` read just before it. A call receives at most
///      63/64 of the gas left at the call (EIP-150). Unless `gasBefore` was enough for the call to receive the full
///      `ZKVM_PROOF_GAS_LIMIT`, the failure may come from the caller's gas limit rather than the proof, so this reverts
///      instead of letting a valid proof be reported as `(false, Unverified)`. The check depends only on `gasBefore`,
///      so it holds however many call frames the gateway uses; the margin covers the call's own cost.
function revertIfProofGasStarved(uint256 gasBefore) pure {
    if (gasBefore < ZKVM_PROOF_GAS_LIMIT + ZKVM_PROOF_GAS_LIMIT / 63 + 20_000) revert InsufficientProofGas();
}

/// @title ZkVmWrappedVerifier
/// @notice Adapter wrapping a succinct zkVM proof of an offchain inference verifier execution.
/// @dev Forwards at most `ZKVM_PROOF_GAS_LIMIT` gas to the gateway, so a malformed proof costs the caller a bounded
///      amount, and reverts with `InsufficientProofGas` when a failed call may have been starved of gas.
contract ZkVmWrappedVerifier is IInferenceVerifier {
    /// @notice Underlying zkVM verification gateway contract.
    IZkVmVerifierGateway public immutable gateway;
    /// @notice Pinned verification key for the guest verifier program.
    bytes32 public immutable guestProgramVKey;
    /// @notice Pinned 4-byte verifier selector that must prefix every proof. It is never zero, so neither the prover
    ///         nor the owner of a routing gateway (such as SP1's or RISC Zero's) can pick another verifier version.
    bytes4 public immutable proofSelector;

    error ZeroAddress();
    error ZeroProofSelector();

    constructor(IZkVmVerifierGateway gateway_, bytes32 guestProgramVKey_, bytes4 proofSelector_) {
        if (address(gateway_) == address(0)) revert ZeroAddress();
        if (proofSelector_ == bytes4(0)) revert ZeroProofSelector();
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
        if (evidence.length < 4 || bytes4(evidence[:4]) != proofSelector) {
            return (false, AssuranceClass.Unverified);
        }
        uint256 gasBefore = gasleft();
        try gateway.verifyProof{gas: ZKVM_PROOF_GAS_LIMIT}(guestProgramVKey, abi.encode(claimDigest), evidence) {
            return (true, AssuranceClass.WrappedValidityProof);
        } catch {
            revertIfProofGasStarved(gasBefore);
            return (false, AssuranceClass.Unverified);
        }
    }
}
