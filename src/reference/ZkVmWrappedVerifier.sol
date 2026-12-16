// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {IERC165, AssuranceClass, IInferenceVerifier, InferenceClaim, InferenceClaims} from "../VerifiableInference.sol";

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

/// @dev Calls `gateway` with the already-encoded `verifyProof` calldata, forwarding at most `ZKVM_PROOF_GAS_LIMIT`, and
///      returns whether it accepted. The calldata is built before `gasleft()` is read and the call copies no return
///      data, so evidence of any size costs nothing between the gas check and the call; the 20,000 margin only covers
///      the call itself. A call receives at most 63/64 of the gas left at the call (EIP-150). If the call fails and
///      the gas left before it could not cover the full cap, the failure may come from the caller's gas limit rather
///      than the proof, so this reverts with `InsufficientProofGas` instead of letting a valid proof be reported as
///      `(false, Unverified)`. The check depends only on the gas left before the call, so it holds however many call
///      frames the gateway uses. A gateway address without code never accepts.
function callZkVmGateway(IZkVmVerifierGateway gateway, bytes memory data) view returns (bool accepted) {
    address target = address(gateway);
    if (target.code.length == 0) return false;
    uint256 gasBefore = gasleft();
    assembly ("memory-safe") {
        accepted := staticcall(ZKVM_PROOF_GAS_LIMIT, target, add(data, 32), mload(data), 0, 0)
    }
    if (!accepted && gasBefore < ZKVM_PROOF_GAS_LIMIT + ZKVM_PROOF_GAS_LIMIT / 63 + 20_000) {
        revert InsufficientProofGas();
    }
}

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
///      use `NativeValuesZkVmVerifier`. Forwards at most `ZKVM_PROOF_GAS_LIMIT` gas to the gateway, so a malformed
///      proof costs the caller a bounded amount, and reverts with `InsufficientProofGas` when a failed call may have
///      been starved of gas.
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
        if (proofBytes.length < 4 || bytes4(proofBytes) != proofSelector) {
            return (false, AssuranceClass.Unverified);
        }
        bytes memory data =
            abi.encodeCall(IZkVmVerifierGateway.verifyProof, (guestProgramVKey, abi.encode(claimDigest), proofBytes));
        return callZkVmGateway(gateway, data)
            ? (true, AssuranceClass.WrappedValidityProof)
            : (false, AssuranceClass.Unverified);
    }
}
