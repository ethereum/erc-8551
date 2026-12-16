# Extending to other proof systems

The reference zkVM verifiers ([`NativeValuesZkVmVerifier`](../src/reference/NativeValuesZkVmVerifier.sol) and [`ZkVmWrappedVerifier`](../src/reference/ZkVmWrappedVerifier.sol)) reach a proof system through one call only:

```solidity
interface IZkVmVerifierGateway {
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes) external view;
}
```

SP1's Groth16 verifier implements this call as it is, so today the verifiers call it directly. This document describes how to add other inner provers and other zkVMs without changing any deployed contract.

Status: a design, not built. Nothing beyond SP1 exists in this repository. The verifier call shapes below are common patterns, not any one vendor's specification; confirm the exact function, failure behaviour and public-values format against the release you deploy.

## Principle: add contracts, never change deployed ones

Every contract here is immutable: there are no proxies and no setters for pins. Extending the setup therefore means deploying new contracts next to the existing ones and pointing something at them:

- a new verifier for a new model commitment, registered as a new route in [`InferenceVerifierRouter`](../src/reference/InferenceVerifierRouter.sol), or pinned directly by a consumer;
- for a new zkVM, one new backend adapter that the new verifier calls instead of SP1.

Deployed verifiers, their routes and the consumers using them keep working unchanged. The verifier source code also stays the same, so every new deployment reuses the reviewed code.

## Which extension needs what

| What is new | New Solidity | New deployments |
| --- | --- | --- |
| A new inner prover (for example another inference prover) wrapped in SP1 | None | Verifier, route |
| A new model or policy for an existing prover | None | Verifier, route |
| An alternative proving system (another zkVM) | One backend adapter per zkVM verifier version | Adapter (shared by all its models), verifier per model, route |
| A prover with its own on-chain verifier, no zkVM | A new `IInferenceVerifier` contract | That contract, route |

## Adding an inner prover on SP1 (no new Solidity)

1. Write an SP1 guest program that runs the inner prover's verifier and publishes either the four native values `abi.encode(model, policy, input, output)` (for `NativeValuesZkVmVerifier`) or `abi.encode(claimDigest)` with a context input (for `ZkVmWrappedVerifier`). The FlashProve proofs in [`test-fork/`](../test-fork/README.md) come from such a program, derived from [Lucid Computing's Sekisho wrapper](https://github.com/Lucid-Computing/sekisho/tree/main/wrapper).
2. Build it reproducibly and record the program key.
3. Define the commitments. The recommended model commitment is `keccak256(abi.encode(systemId, innerVerifierCommitment, nativeModelCommitment, pinnedFilesHash))`. `systemId` names the inner prover and its version, so the same weights proved by two provers give two model commitments and two routes.
4. Deploy `NativeValuesZkVmVerifier(sp1Verifier, programKey, selector, modelCommitment, policyCommitment, nativeModel, nativePolicy)` or `ZkVmWrappedVerifier(sp1Verifier, programKey, selector)`. Pin one SP1 verifier version directly, never SP1's gateway (it routes by the proof's first 4 bytes and its owner can add routes).
5. Register the route: `registerRoute(modelCommitment, verifier)` on a router whose owner you trust, or have consumers pin the verifier directly.
6. Publish a soundness descriptor ([`docs/SOUNDNESS_DESCRIPTOR.md`](SOUNDNESS_DESCRIPTOR.md)) and add Sepolia fork tests with a real proof, as in [`test-fork/`](../test-fork/README.md).

## Adding a zkVM through a backend adapter

A backend adapter is a small contract that implements `IZkVmVerifierGateway` and translates the call into the vendor verifier's own function. The verifiers above are then deployed unchanged, with the adapter's address where the SP1 verifier's address went.

### What every adapter must guarantee

The verifiers rely on `callZkVmGateway` (in `ZkVmWrappedVerifier.sol`), which treats a call that returns as "valid" and a call that reverts as "invalid". An adapter must therefore:

1. **Revert on every invalid proof.** If the vendor verifier returns `false` instead of reverting, the adapter reverts on `false`.
2. **Be immutable and pinned to one vendor verifier version.** Never point it at a vendor's version router or at a contract an owner can change. If a vendor only offers a pausable wrapper, state the pause owner in the soundness descriptor.
3. **Be a `view` call with no state.** The verifiers call it with `staticcall`.
4. **Stay within the gas cap.** Verifiers forward at most `ZKVM_PROOF_GAS_LIMIT` (1,000,000 gas) to the backend and revert with `InsufficientProofGas` when a failed call may have been starved. For scale: one valid SP1 v6.1.0 Groth16 check of the D1 proof used 233,337 gas through `NativeValuesZkVmVerifier` (`test_FlippedProofGasIsCapped`, Sepolia fork at block 12317755, forge 1.10.1, proof made on 16 December 2026).
5. **Keep a 4-byte version selector at the start of the proof.** The verifiers require a non-zero `proofSelector` and reject proofs whose first 4 bytes differ. If the vendor's proofs carry their own version selector, keep it. If they do not, the adapter defines a fixed 4-byte tag, checks it and strips it before calling the vendor verifier.
6. **Check any extra pins itself.** Values the vendor verifier needs besides the program key (for example a VM configuration commitment) are adapter immutables, set at deployment.

### Steps

1. Port the guest program to the zkVM, publishing the same layout as above. Record the program identifier the proving system's on-chain verifier expects (a program key, image ID or executable commitment).
2. Write the adapter test first: a mock vendor verifier, plus the checklist in "Tests every adapter needs" below.
3. Deploy the adapter once per vendor verifier version. Several verifiers (one per model) can share it.
4. Deploy the verifiers with the adapter as their backend, then register routes or let consumers pin them, as in the SP1 steps.
5. Add a `backend` section to the soundness descriptor: proof system and version, vendor verifier address, adapter address, trusted setup, and any pause owner.
6. Add Sepolia fork tests against the real vendor verifier with a real proof, including negative controls.

### Common verifier shapes

Alternative proving systems expose on-chain verifiers in a few recurring shapes. The adapter's job is only to map `verifyProof(programKey, publicValues, proof)` onto one of them.

| Shape of the vendor verifier | Adapter mapping | Points to check |
| --- | --- | --- |
| Same call as SP1: program key, public values, proof | None needed; pin the vendor verifier directly | It reverts on an invalid proof |
| Takes a hash of the public values instead of the bytes, for example `verify(proof, programId, sha256(publicValues))` | Hash the public values with the same hash function, reorder the arguments | The hash function and encoding match what the guest commits; a leading version selector in the proof is kept, so the `proofSelector` pin applies |
| Takes an extra commitment besides the program, for example a VM or circuit configuration commitment | Pin the extra commitment as an adapter immutable; use the program commitment as the program key | Both commitments are canonical field elements (below the field modulus) before the call; the public-values length and layout the verifier expects |
| Returns `bool` instead of reverting | Revert when it returns `false` | Guarantee 1 above |
| Has no version selector in the proof | Define a fixed 4-byte tag, check it and strip it | Guarantee 5 above |

For any vendor:

- Pin one verifier version directly. Avoid the vendor's version router (it picks the version from bytes in the proof, and its owner can add versions) and, unless declared in the soundness descriptor, any owner-pausable wrapper.
- Read the vendor's security advisories before choosing a version. Input-validation bugs in on-chain verifiers (for example missing range checks on commitments) have been reported for production verifiers; use a fixed release and repeat the checks in the adapter where they are cheap.
- Measure gas per check and proving time on your own hardware before relying on them.

## Model commitments, routes and zkVMs

A router holds one route per `modelCommitment`. Two cases follow:

- **A new inner prover** has its own `systemId`, so its model commitment differs from every existing one and its route never collides with an existing route.
- **The same inner prover wrapped by two zkVMs** (for example FlashProve through SP1 and through an alternative proving system) gives the same model commitment, because the commitment names the inner prover, not the outer zkVM. One router can then hold only one of them. Use a second router, or include the outer zkVM's program identifier in `innerVerifierCommitment` for the new deployment.

The same rule separates content-only and action-bound routes for one model: they need separate routers ([`script/DeployActionBoundD1.s.sol`](../script/DeployActionBoundD1.s.sol) deploys its own).

## Tests every adapter needs

Each binding needs a negative control (hard rule 1 in [AGENTS.md](../AGENTS.md)). For an adapter:

| Case | Expected |
| --- | --- |
| Valid proof, pinned program key and public values | Verifier returns `(true, WrappedValidityProof)` |
| One flipped proof byte | Fails, within the gas cap |
| Other program key | Fails |
| Changed public values | Fails |
| Other or missing version selector (or adapter tag) | Fails |
| Extra pins (for example `appVmCommit`) changed | Fails |
| Vendor verifier that returns `false` instead of reverting (mock) | Fails |
| Caller gas too low for the cap | Reverts with `InsufficientProofGas`, never `(false, Unverified)` |

For each check the adapter adds, remove it and confirm that the matching test fails.

## What stays unchanged

- The ERC-8551 interfaces in [`src/VerifiableInference.sol`](../src/VerifiableInference.sol).
- `NativeValuesZkVmVerifier`, `ZkVmWrappedVerifier` and `InferenceVerifierRouter`: source, bytecode and every deployed instance.
- The SP1 path, which needs no adapter.
- Existing consumers. A consumer accepts a new prover or zkVM only after its admin adds the new model commitment or verifier to its own configuration.
