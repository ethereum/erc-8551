// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {IZkVmVerifierGateway} from "./ZkVmWrappedVerifier.sol";

/// @title IRiscZeroGroth16Verifier
/// @notice Subset of one version-specific RISC Zero Groth16 verifier (risc0-ethereum `RiscZeroGroth16Verifier`, for
///         example v3.2.0) used by `RiscZeroGatewayAdapter`.
interface IRiscZeroGroth16Verifier {
    /// @notice Verifies `seal` for program `imageId` with journal hash `journalDigest` (sha256); reverts if invalid.
    function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external view;

    /// @notice 4-byte selector every seal for this verifier version starts with.
    function SELECTOR() external view returns (bytes4);
}

/// @title RiscZeroGatewayAdapter
/// @notice Backend adapter that lets `ZkVmWrappedVerifier` and `NativeValuesZkVmVerifier` accept RISC Zero Groth16
///         proofs, unchanged. It maps `verifyProof(programVKey, publicValues, proofBytes)` onto RISC Zero's
///         `verify(seal, imageId, sha256(journal))`: the program key is the image ID, the public values are the
///         journal, and the proof is the seal with RISC Zero's own 4-byte selector kept in front.
/// @dev Pins one version-specific verifier and its selector. The constructor reads `SELECTOR()` from the verifier and
///      requires it to equal the pinned selector, so the adapter cannot be pointed at RISC Zero's version router or at
///      its emergency-stop wrapper (neither exposes `SELECTOR()`) or at a verifier of another version. `verifyProof`
///      reverts on a proof with another selector before calling the verifier, which checks it again. RISC Zero's
///      `verify` returns no data, so a call that succeeds with return data (for example a contract that returns
///      `false` instead of reverting) is treated as a rejection, and so is a verifier address that has no code.
contract RiscZeroGatewayAdapter is IZkVmVerifierGateway {
    /// @notice Pinned version-specific RISC Zero Groth16 verifier.
    IRiscZeroGroth16Verifier public immutable verifier;
    /// @notice Pinned 4-byte selector that must prefix every proof.
    bytes4 public immutable proofSelector;

    error ZeroAddress();
    error ZeroProofSelector();
    error SelectorNotOfVerifier(bytes4 pinned, bytes4 verifierSelector);
    error WrongProofSelector();
    error ProofRejected();

    constructor(IRiscZeroGroth16Verifier verifier_, bytes4 proofSelector_) {
        if (address(verifier_) == address(0)) revert ZeroAddress();
        if (proofSelector_ == bytes4(0)) revert ZeroProofSelector();
        bytes4 verifierSelector = verifier_.SELECTOR();
        if (verifierSelector != proofSelector_) revert SelectorNotOfVerifier(proofSelector_, verifierSelector);
        verifier = verifier_;
        proofSelector = proofSelector_;
    }

    /// @inheritdoc IZkVmVerifierGateway
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view {
        if (proofBytes.length < 4 || bytes4(proofBytes[:4]) != proofSelector) revert WrongProofSelector();
        // A call to an address without code succeeds with no return data, so it would read as an accept.
        if (address(verifier).code.length == 0) revert ProofRejected();
        (bool ok, bytes memory ret) = address(verifier)
            .staticcall(
                abi.encodeCall(IRiscZeroGroth16Verifier.verify, (proofBytes, programVKey, sha256(publicValues)))
            );
        if (!ok || ret.length != 0) revert ProofRejected();
    }
}
