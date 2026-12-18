// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

import {IProofBackend} from "../IProofBackend.sol";

/// @title ISP1VersionedVerifier
/// @notice Subset of one version-specific SP1 verifier (for example `SP1VerifierGroth16` v6.1.0) used by `Sp1Backend`.
interface ISP1VersionedVerifier {
    /// @notice Verifies an SP1 proof for `programVKey` and `publicValues`, reverting if invalid.
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view;

    /// @notice Hash whose first 4 bytes every proof for this verifier version starts with.
    function VERIFIER_HASH() external view returns (bytes32);
}

/// @title Sp1Backend
/// @notice `IProofBackend` adapter for one SP1 verifier version. SP1 is reached through this adapter like any other
///         proving system, so the reference verifiers hold no SP1-specific logic.
/// @dev Pins one version-specific SP1 verifier and its 4-byte selector. The constructor checks the selector against
///      the verifier's own `VERIFIER_HASH()`, so the adapter cannot be pointed at SP1's gateway (which routes by the
///      proof's first 4 bytes and has no `VERIFIER_HASH`) or at a verifier of another version. `verify` rejects a proof
///      with another selector before calling the verifier, which also checks it.
contract Sp1Backend is IProofBackend {
    /// @notice Pinned version-specific SP1 verifier.
    ISP1VersionedVerifier public immutable sp1Verifier;
    /// @notice Pinned 4-byte selector that must prefix every proof.
    bytes4 public immutable proofSelector;
    /// @inheritdoc IProofBackend
    uint256 public immutable override maxVerifyGas;

    error ZeroAddress();
    error ZeroProofSelector();
    error ZeroGasLimit();
    error SelectorNotOfVerifier(bytes4 pinned, bytes4 verifierSelector);
    error WrongProofSelector();

    constructor(ISP1VersionedVerifier sp1Verifier_, bytes4 proofSelector_, uint256 maxVerifyGas_) {
        if (address(sp1Verifier_) == address(0)) revert ZeroAddress();
        if (proofSelector_ == bytes4(0)) revert ZeroProofSelector();
        if (maxVerifyGas_ == 0) revert ZeroGasLimit();
        bytes4 verifierSelector = bytes4(sp1Verifier_.VERIFIER_HASH());
        if (verifierSelector != proofSelector_) revert SelectorNotOfVerifier(proofSelector_, verifierSelector);
        sp1Verifier = sp1Verifier_;
        proofSelector = proofSelector_;
        maxVerifyGas = maxVerifyGas_;
    }

    /// @inheritdoc IProofBackend
    function verify(bytes32 programId, bytes calldata publicValues, bytes calldata proof) external view override {
        if (proof.length < 4 || bytes4(proof[:4]) != proofSelector) revert WrongProofSelector();
        sp1Verifier.verifyProof(programId, publicValues, proof);
    }
}
