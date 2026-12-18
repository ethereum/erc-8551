// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.20;

/// @title IProofBackend
/// @notice Proving-system-neutral call from the reference zkVM verifiers to one pinned proof verifier.
/// @dev Every proving system, SP1 included, is reached through one adapter per vendor verifier version, so the
///      verifiers hold no vendor logic. An adapter:
///      - MUST revert on every invalid proof, and MUST be callable with STATICCALL.
///      - MUST revert unless `proof` proves the program `programId`. If the vendor verifier hard-codes one program (a
///        per-circuit verifier), the adapter pins that program's identifier as an immutable and reverts when
///        `programId` differs.
///      - MUST be immutable code that calls one version-specific vendor verifier directly, never a vendor router, a
///        proxy, or an account with an EIP-7702 delegation (its key holder can change the code it runs). If the
///        vendor's proofs carry a version selector, the adapter MUST pin it, MUST reject proofs with any other
///        selector, and MUST check at deployment that it equals the pinned verifier's own selector.
///      - MUST declare in `maxVerifyGas` enough gas for a valid check through every call frame the check uses, each of
///        which keeps back 1/64 of its gas (EIP-150), with headroom for gas repricing in later network upgrades. The
///        verifiers read it once, so a value that is too low makes every valid proof fail for good.
///      - MUST bind `publicValues` without unchecked `mod r` reduction (ERC-8551): the vendor verifier hashes the
///        exact bytes into its public input keeping at least 253 bits of the digest, or the adapter does so itself,
///        or the adapter splits the bytes into limbs that are each below the scalar field modulus r. It MUST never
///        read `publicValues` as field elements reduced mod r.
///      Values the vendor verifier needs besides `programId`, `publicValues` and `proof` (a proof version selector, a
///      VM configuration commitment, preprocessing data) are adapter immutables or travel inside `proof`, where the
///      adapter binds them to `programId`. A pinned adapter has no vendor kill switch: a vendor freezing a version in
///      its own router does not reach it. Stopping a broken backend is up to the consumer, or to a router it
///      delegates that to, which stops routing claims to the verifiers that use the backend.
interface IProofBackend {
    /// @notice Returns if `proof` shows that the program `programId` committed exactly `publicValues`; reverts
    ///         otherwise.
    /// @param programId Program identifier the vendor verifier expects (for example an SP1 program key, a RISC Zero
    ///        image ID, or a Jolt preprocessing digest).
    /// @param publicValues Exact public output bytes of the program; the adapter applies any hashing the vendor needs.
    /// @param proof Proof bytes in the adapter's format.
    function verify(bytes32 programId, bytes calldata publicValues, bytes calldata proof) external view;

    /// @notice Gas a verifier forwards to `verify`. A verifier reads it once, when it is deployed.
    function maxVerifyGas() external view returns (uint256);
}

/// @notice The caller left too little gas to forward the full proof gas limit to the backend.
error InsufficientProofGas();

/// @notice `backend` has no code, or declared a proof gas limit of zero or above `type(uint64).max`.
error InvalidProofBackend(address backend);

/// @dev Reads and checks the gas limit `backend` declares. The upper bound only keeps the gas arithmetic in
///      `callProofBackend` far from overflow; it is not sized for any proving system.
function readProofGasLimit(IProofBackend backend) view returns (uint256 gasLimit) {
    if (address(backend).code.length == 0) revert InvalidProofBackend(address(backend));
    gasLimit = backend.maxVerifyGas();
    if (gasLimit == 0 || gasLimit > type(uint64).max) revert InvalidProofBackend(address(backend));
}

/// @dev Calls `backend` with the already-encoded `verify` calldata, forwarding at most `gasLimit`, and returns whether
///      it accepted. The calldata is built before `gasleft()` is read and the call copies no return data, so evidence
///      of any size costs nothing between the gas check and the call; the 20,000 margin only covers the call itself.
///      A call receives at most 63/64 of the gas left at the call (EIP-150). If the call fails and the gas left before
///      it could not cover the full limit, the failure may come from the caller's gas limit rather than the proof, so
///      this reverts with `InsufficientProofGas` instead of letting a valid proof be reported as `(false, Unverified)`.
///      The check depends only on the gas left before the call, so it detects a starved call however many call
///      frames the backend uses. It does not detect a declared limit that is too low for a valid check: each call
///      frame inside the backend keeps back a further 1/64, which `maxVerifyGas` must cover. A backend address without
///      code never accepts.
function callProofBackend(IProofBackend backend, uint256 gasLimit, bytes memory data) view returns (bool accepted) {
    address target = address(backend);
    if (target.code.length == 0) return false;
    uint256 gasBefore = gasleft();
    assembly ("memory-safe") {
        accepted := staticcall(gasLimit, target, add(data, 32), mload(data), 0, 0)
    }
    if (!accepted && gasBefore < gasLimit + gasLimit / 63 + 20_000) {
        revert InsufficientProofGas();
    }
}
