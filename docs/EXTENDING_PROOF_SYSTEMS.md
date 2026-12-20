# Extending to other proof systems

The reference zkVM verifiers ([`NativeValuesZkVmVerifier`](../src/reference/NativeValuesZkVmVerifier.sol) and [`ZkVmWrappedVerifier`](../src/reference/ZkVmWrappedVerifier.sol)) hold no proving-system logic. They reach a proof system through one interface, [`IProofBackend`](../src/reference/IProofBackend.sol):

```solidity
interface IProofBackend {
    function verify(bytes32 programId, bytes calldata publicValues, bytes calldata proof) external view;
    function maxVerifyGas() external view returns (uint256);
}
```

Every proving system is reached through one backend adapter per vendor verifier version. SP1 is no exception: [`Sp1Backend`](../src/reference/backends/Sp1Backend.sol) is its adapter, and no proving system is called directly. This document describes how to add inner provers and proving systems without changing any deployed contract.

Status: `Sp1Backend` is built and checked against real SP1 Groth16 proofs on a Sepolia fork ([`test-fork/`](../test-fork/README.md)). For RISC Zero and Jolt, [`test/ProofBackendShapes.t.sol`](../test/ProofBackendShapes.t.sol) holds test-only adapters around mock verifiers with each system's call shape. They show that both fit `IProofBackend` with no change to the verifiers: RISC Zero as its 3.2.0 verifier exists today, Jolt if a future EVM verifier takes a similar shape. They are not implementations.

## Principle: add contracts, never change deployed ones

Every contract here is immutable: there are no proxies and no setters for pins. Extending the setup therefore means deploying new contracts next to the existing ones and pointing something at them:

- a new verifier for a new model commitment, registered as a new route in [`InferenceVerifierRouter`](../src/reference/InferenceVerifierRouter.sol), or pinned directly by a consumer;
- for a new proving system or a new vendor verifier version, one new backend adapter that the new verifier pins.

Deployed verifiers, adapters, routes and the consumers using them keep working unchanged. The verifier source code also stays the same for every proving system, so every new deployment reuses the reviewed code.

## The interface

| Part | Why it has this shape |
| --- | --- |
| `bytes32 programId` | Fits an SP1 program key and a RISC Zero image ID directly. Where a verifier needs more than a 32-byte identifier, the adapter defines `programId` as a hash of it and binds it: Jolt's verifier needs the full preprocessing object, and its own digest is SHA3-256, which the EVM has no precompile for, so a Jolt-like adapter takes the object in `proof` and requires `keccak256(object) == programId`. Anything else a vendor verifier needs is an adapter immutable, or travels inside `proof` in the same way. |
| `bytes publicValues` | The exact public output bytes. An adapter can hash bytes (RISC Zero takes `sha256(journal)`), but cannot recover bytes from a digest, so bytes are the more general shape. |
| `bytes proof` | Opaque to the verifiers. The adapter defines its layout, including any version selector. |
| Revert on an invalid proof | The verifiers treat a call that returns as valid and a call that reverts as invalid. An adapter around a vendor verifier that returns `bool` reverts on `false`. |
| `maxVerifyGas()` | The adapter declares the gas a check needs. A verifier reads it once at deployment, stores it as `proofGasLimit`, and forwards at most that much. The verifiers accept any value from 1 to `type(uint64).max`; the bound only keeps the gas arithmetic away from overflow and is not sized for any proving system. |

## Which extension needs what

| What is new | New Solidity | New deployments |
| --- | --- | --- |
| A new inner prover (for example another inference prover) run inside a zkVM that has an adapter | None | Verifier, route |
| A new model or policy for an existing prover | None | Verifier, route |
| A new version of a vendor verifier (for example after a security fix) | None: new instances of the same adapter and verifier code | Adapter, verifier per model, and a new router: after a soundness break, or for a planned upgrade (see "Retiring a backend" and "Planned upgrades") |
| A new proving system with an on-chain verifier | One adapter contract | Adapter (shared by all its models), verifier per model, route |
| A prover with its own on-chain verifier for the claim, no zkVM | A new `IInferenceVerifier` contract | That contract, route |

## Adding an inner prover (no new Solidity)

1. Write a guest program for a proving system that has an adapter. The guest runs the inner prover's verifier and publishes either the four native values `abi.encode(model, policy, input, output)` (for `NativeValuesZkVmVerifier`) or `abi.encode(claimDigest)` with a context input (for `ZkVmWrappedVerifier`). The FlashProve proofs in [`test-fork/`](../test-fork/README.md) come from such a program for SP1, derived from [Lucid Computing's Sekisho wrapper](https://github.com/Lucid-Computing/sekisho/tree/main/wrapper).
2. Build it reproducibly and record the program identifier the vendor verifier expects (program key, image ID or preprocessing digest).
3. Define the commitments. The recommended model commitment is `keccak256(abi.encode(systemId, innerVerifierCommitment, nativeModelCommitment, pinnedFilesHash))`. `systemId` names the inner prover and its version, and `innerVerifierCommitment` covers the inner verifier as built for one proving system (for D1 it includes the SP1 program key of `cpv.elf`).
4. Deploy `NativeValuesZkVmVerifier(backend, programId, modelCommitment, policyCommitment, nativeModel, nativePolicy)` or `ZkVmWrappedVerifier(backend, programId)`, with the existing adapter of that proving system as `backend`.
5. Register the route: `registerRoute(modelCommitment, verifier)` on a router whose owner you trust, or have consumers pin the verifier directly.
6. Publish a soundness descriptor ([`docs/SOUNDNESS_DESCRIPTOR.md`](SOUNDNESS_DESCRIPTOR.md)) and add Sepolia fork tests with a real proof, as in [`test-fork/`](../test-fork/README.md).

## Adding a proving system through an adapter

An adapter is a small contract that implements `IProofBackend` and translates the call into the vendor verifier's own function. The verifiers are then deployed unchanged, with the adapter as `backend`.

### What every adapter must guarantee

1. **Revert on every invalid proof.** If the vendor verifier returns `false` instead of reverting, the adapter reverts on `false`.
2. **Bind `programId`.** Revert unless the proof proves the program `programId`. A vendor verifier with one hard-coded circuit takes no program identifier, so the adapter pins that circuit's identifier as an immutable and reverts when `programId` differs. Otherwise the verifier's program pin, and the descriptor's program key, mean nothing.
3. **Pin one vendor verifier version directly.** Call the version-specific verifier contract (for SP1, `SP1VerifierGroth16` v6.1.0 at its own address; for RISC Zero, `RiscZeroGroth16Verifier` 3.2.0), never the vendor's version router, a proxy, or an account with an EIP-7702 delegation (`cast code` returns 23 bytes starting `0xef0100`), whose key holder can change the code it runs. A router picks the version from bytes in the proof, and its owner can add or remove versions. If a vendor only offers an owner-pausable wrapper, state the pause owner in the soundness descriptor. A pinned adapter has no vendor kill switch: a vendor freezing a version in its own router does not reach it. Retiring a broken backend is done with `revokeRoute` (see "Retiring a backend").
4. **Pin the version selector, if the vendor has one.** SP1 and RISC Zero proofs start with a 4-byte selector of the verifier version. The adapter pins it, rejects proofs with another selector, and checks at deployment that it matches the vendor verifier (`Sp1Backend` reads `VERIFIER_HASH()`), so the adapter cannot be pointed at a router. A vendor without a selector needs no tag: the pinned address already fixes the version.
5. **Be immutable, stateless and `view`.** The verifiers call it with `staticcall`.
6. **Declare an honest `maxVerifyGas()`.** Measure a valid check through the adapter and leave a margin that covers the 1/64 of gas each nested call frame keeps back (EIP-150) and gas repricing in later network upgrades, such as a more expensive pairing precompile. The verifiers read the value once, so if it is too low every valid proof fails for good and the verifier must be replaced. A malformed proof can consume all of it, which is the most a caller then pays. For scale: one valid SP1 v6.1.0 Groth16 check of the D1 proof uses 237,595 gas through `NativeValuesZkVmVerifier` and `Sp1Backend` (`test_FlippedProofGasIsCapped`, Sepolia fork at block 12317755, forge 1.10.1), and `Sp1Backend` declares 1,000,000.
7. **Bind `publicValues` without unchecked `mod r` reduction.** ERC-8551 forbids reducing a commitment mod r unchecked. The vendor verifier hashes the exact bytes with at least 253 bits of the digest kept, or the adapter hashes them itself, or the adapter splits them into limbs that are each below the scalar field modulus r. Never pass `publicValues` to a verifier that reads them as field elements reduced mod r: two different claim digests congruent mod r would then verify with the same proof. SP1 v6.1.0 hashes the public values with SHA-256 and keeps 253 bits; RISC Zero takes `sha256(journal)`, which the adapter computes.
8. **Check any extra pins itself.** Values the vendor verifier needs besides the program identifier (for example a VM configuration commitment, or a Jolt preprocessing object) are adapter immutables, or travel in `proof` and are checked against `programId` by the adapter.

### Steps

1. Port the guest program to the proving system, publishing the same layout as above.
2. Write the adapter test first: a mock vendor verifier, plus the checklist in "Tests every adapter needs" below. [`test/ProofBackendShapes.t.sol`](../test/ProofBackendShapes.t.sol) has worked examples for RISC Zero's and a Jolt-like shape.
3. Deploy the adapter once per vendor verifier version. Several verifiers (one per model) can share it.
4. Deploy the verifiers with the adapter as their backend, then register routes or let consumers pin them.
5. Add a `backend` section to the soundness descriptor: adapter address, proof system and version, vendor verifier address, selector if any, declared gas limit, trusted setup, and any pause owner.
6. Add Sepolia fork tests against the real vendor verifier with a real proof, including negative controls.

### Common verifier shapes

| Shape of the vendor verifier | Adapter mapping | Example |
| --- | --- | --- |
| Program key, public value bytes, proof; reverts on failure; proof starts with a version selector | Check the selector, pass the arguments through | SP1 (`Sp1Backend`) |
| Proof first, program identifier, a hash of the public values; reverts on failure; selector in the proof | Check the selector, compute `sha256(publicValues)`, reorder the arguments | RISC Zero 3.2.0: `verify(bytes seal, bytes32 imageId, bytes32 journalDigest)` (`RiscZeroShapeBackend` in the shape tests) |
| Takes extra data besides the program identifier, returns `bool`, reports a failure flag | Carry the extra data in `proof`, require its hash to equal `programId`, fix the failure flag to "no failure", revert on `false` | A Jolt-like verifier, if a future one takes this shape (`JoltShapeBackend` in the shape tests) |
| Takes an extra commitment, for example a VM configuration | Pin it as an adapter immutable | Configured zkVMs |
| Verification key hard-coded (one circuit per contract), takes only public inputs, returns `bool` | Pin the circuit's identifier as an immutable, require `programId` to equal it, pass public inputs without `mod r` reduction, revert on `false` | snarkjs or gnark Groth16 exports, Noir `HonkVerifier` |

For any vendor:

- Read the vendor's security advisories before choosing a version. RISC Zero published GHSA-mm6c-35cm-g4x2 (11 November 2026, verifiers 3.0.0 and earlier accept a chosen invalid claim) and GHSA-q269-jqj2-29mg (15 December 2026, verifiers 3.1.0 and earlier accept forged receipts). In both, the circuits were broken and the Solidity was correct, so only moving to a fixed version helps (see "Retiring a backend").
- Measure gas per check and proving time on your own hardware before relying on them.

### Status of RISC Zero and Jolt (18 December 2026)

- **RISC Zero** has a production on-chain Groth16 verifier (risc0-ethereum v3.2.0, `0x1C41Bfb0C782a517B68ac7aD6e737aFE3f85d7d3` on Sepolia and mainnet, selector `0x2f34b762`). It fits the second shape above. One `verify` call costs 226,024 gas in the risc0-ethereum v3.2.0 `RiscZeroGroth16Verifier` test suite (`forge test --gas-report`, call body only, without the 21,000 base cost or calldata). Pin 3.2.0 or later only.
- **Jolt** (a16z) has no Solidity verifier. An early partial `jolt-evm-verifier` package was deleted in July 2025, and the 2026 wrapper and Solidity verifier pull requests (#1837, #1887, #1888, #1890, #1893) were closed unmerged. The project calls itself alpha (v0.3.0-alpha). Until a16z ships an EVM verifier, Jolt-proved inference can only reach Ethereum as an inner prover: the Jolt verifier runs inside a guest of a proving system that has an adapter, with no new Solidity. Such a guest must require the Jolt panic flag to be `false` (a16z/jolt issue #1379).

## Retiring a backend

Adapters are immutable, so a vendor verifier with a soundness bug cannot be patched in place, and the router never lets a revoked model be registered again. A broken backend is retired and replaced by new instances, with the same steps for every proving system:

1. **Revoke.** List every router whose routes reach the broken vendor verifier version, through any adapter instance (for D1 that is two routers: the content-only one and the action-bound one, each with its own `Sp1Backend` on SP1 v6.1.0). On each of those routers, the owner calls `revokeRoute(modelCommitment)` for each model whose verifier reaches it. Those claims fail closed at once. Actions already pending in a consumer settle against the config of their own epoch, so they can no longer settle by proof and go to the consumer's fallback path after their deadline.
2. **Deploy.** For each affected router (R1), deploy one replacement router (R2) with the same owner, plus new instances of the existing code: an adapter pinned to the fixed vendor verifier and a verifier per affected model. Register each affected model on its R2 with `registerRoute`. One R2 cannot replace two routers, because a router holds one route per model. Model commitments do not change, and neither do guest programs, unless the vendor requires new proofs.
3. **Record.** Add each R2 to `deployments/<chainId>.json` next to the R1 it replaces (one old/new pair per affected router), mark the revoked routes on each R1 with the reason (see the revocation policy), and run the fork tests against each R2 with a real proof, including a proof that only the broken version accepts.
4. **Repin.** Each consumer moves its pinned verifier address from its R1 to the paired R2 through its own timelocked config change. Its model commitment stays the same. Models whose backend was not affected stay on R1. Before the change activates, the consumer checks R2 (see "Checking a new router").

### Planned upgrades

A planned upgrade is a new vendor verifier version with no soundness break behind it. The old raw verifier keeps working, so an upgrade is never forced: it is offered. It uses steps 2 to 4 above without step 1, so nothing is revoked:

1. **Only for a concrete reason.** Deploy an upgrade router only when a prover the guest needs no longer produces proofs for the pinned version, or when the new version saves at least the gas threshold the owner publishes in `deployments/<chainId>.json`. Batch pending upgrades into one router, so routers stay few.
2. **Deploy and register.** New adapter instance pinned to the new version, a verifier per model, and a new router with the same owner. Register the same model commitments there.
3. **Mark one router as current.** In `deployments/<chainId>.json` each model has exactly one router with status `current` per context scope (`content` or `action`, as in the soundness descriptor), because a content-only route and an action-bound route for the same model need separate routers. Older routers for that model are `superseded`: still live, still endorsed, and revoked only under the revocation policy.
4. **Consumers move when they choose**, through their own timelock, after checking the new router.

### Checking a new router

A consumer that repins (after a break or for an upgrade) trusts the owner's registrations on the new router, so it checks them before its config change activates:

- the router is listed in `deployments/<chainId>.json` with the owner of its old router;
- `routeOf(modelCommitment)` on the new router is live and names a verifier the descriptor lists;
- that verifier's `backend()` and `programId()` match the descriptor;
- that backend's vendor verifier address, version selector and `maxVerifyGas()` match the descriptor, and the backend, the verifier and the vendor verifier are each contract code: not a router, a proxy, or an EIP-7702 delegated account (`cast code` returns 23 bytes starting `0xef0100`).

A guest program bug that changes the program key is handled the same way: revoke on R1, then deploy the fixed verifier behind a new router.

### Revocation policy

The router owner revokes a route only when the verifier behind it can accept a false claim:

- a published soundness advisory for the pinned vendor verifier version, adapter, verifier or guest program; or
- a demonstrated forgery: a proof that verifies a claim it must not verify.

The owner never revokes to deprecate a version or to push consumers to upgrade. Every revocation is recorded in `deployments/<chainId>.json` with the reason, the advisory or forgery reference, and the replacement router, if any.

A revocation removes the router's endorsement. It does not change or remove the revoked verifier, which stays deployed and immutable.

### Two trust models for consumers

| | Delegated: pin the router | Self-custody: pin a verifier directly |
| --- | --- | --- |
| What the consumer pins | Router address and model commitment | The version-specific verifier and model commitment |
| Who can stop a broken backend | The router owner, at once, through `revokeRoute` | Only the consumer, through its own timelocked config change; it is exposed until the change activates |
| What the owner can do to the consumer | Make its claims fail (liveness), never make a false claim pass on the router it pins. On a new router the owner chooses the verifiers, so moving there is a new trust decision | Nothing |
| Duty of the consumer | Check `routeOf(model)` before pinning, and check every new router before moving to it ("Checking a new router") | Watch vendor advisories and act on them itself |

A consumer that disagrees with a revocation can move from the router to the revoked verifier directly, through its own timelock. That verifier is unchanged, but the consumer then accepts the risk the revocation flagged, and its actions fall back to review until the change activates.

## Model commitments, routes and proving systems

The consumer picks the proving system. It does so by pinning a router and a model commitment, and the route for that commitment fixes one verifier and one adapter.

The recommended model commitment names the inner verifier as built for one proving system, because `innerVerifierCommitment` covers that build. For D1 it is `keccak256(abi.encodePacked(cpv.elf SP1 program key, FlashProve build hash))` (`deployments/11155111.json`). The model commitment does not name the outer program or the vendor verifier version: the route does (router, then verifier, then adapter). So:

- **A new inner prover** has its own `systemId`, so its model commitment and route never collide with an existing one.
- **The same inner prover on another proving system** is a new build with a new program identifier, so it gets a new `innerVerifierCommitment`, a new model commitment and a new route. A consumer moves to it by changing its pinned model commitment, through its own config delay. One router can hold both, one route each.
- **A new vendor verifier version for the same guest program** keeps the model commitment. Routes are set once, so the new version gets a new router, after a soundness break or as a planned upgrade (see "Retiring a backend").

The same rule separates content-only and action-bound routes for one model: they need separate routers ([`script/DeployActionBoundD1.s.sol`](../script/DeployActionBoundD1.s.sol) deploys its own).

## Tests every adapter needs

Each binding needs a negative control (hard rule 1 in [AGENTS.md](../AGENTS.md)). For an adapter:

| Case | Expected |
| --- | --- |
| Valid proof, pinned program and public values | Verifier returns `(true, WrappedValidityProof)` |
| One flipped proof byte | Fails, within the declared gas limit |
| Other program identifier | Fails |
| Changed public values | Fails |
| Public values congruent mod r to the proven ones (`test_ProofBackendPublicValuesAreNotReducedModR`) | Fails |
| Other or missing version selector (if the vendor has one) | Fails |
| Adapter pointed at a vendor router or a verifier of another version | Deployment reverts |
| Extra pins changed | Fails |
| Vendor verifier that returns `false` instead of reverting (mock) | Fails |
| Caller gas too low for the declared limit | Reverts with `InsufficientProofGas`, never `(false, Unverified)` |

For each check the adapter adds, remove it and confirm that the matching test fails.

## What stays unchanged

- The ERC-8551 interfaces in [`src/VerifiableInference.sol`](../src/VerifiableInference.sol).
- `NativeValuesZkVmVerifier`, `ZkVmWrappedVerifier`, `IProofBackend` and `InferenceVerifierRouter`: source, bytecode and every deployed instance.
- Existing adapters and consumers. A consumer accepts a new prover or proving system only after its admin adds the new model commitment or verifier to its own configuration.
