<div align="center">

<h1>VIAG: Verifiable Inference and Action Gating (ERC-8551)</h1>

<p><strong>ERC-8551 (Draft) specification and Solidity reference suite for verifying offchain ML inference claims and gating contract actions.</strong><br>
Model-agnostic EIP-712 claim binding, explicit verification assurance classes, synchronous and asynchronous settlement, and liveness-safe action gates.</p>

<a href="https://github.com/AbdelStark/viag-erc/actions/workflows/ci.yml"><img alt="CI status" src="https://img.shields.io/github/actions/workflow/status/AbdelStark/viag-erc/ci.yml?branch=main&style=for-the-badge&label=CI&logo=githubactions&logoColor=white"></a>
<a href="https://github.com/ethereum/ERCs/pull/2340"><img alt="ERC-8551 Draft" src="https://img.shields.io/badge/ERC--8551-Draft%20(PR%20%232340)-1B3BFF?style=for-the-badge"></a>
<a href="https://ethereum-magicians.org/t/erc-8551-verifiable-inference-and-action-gating/30687"><img alt="Ethereum Magicians discussion" src="https://img.shields.io/badge/discussion-Ethereum%20Magicians-6F42C1?style=for-the-badge"></a>
<a href="LICENSE.md"><img alt="CC0-1.0 licence" src="https://img.shields.io/badge/licence-CC0--1.0-0B0B0B?style=for-the-badge"></a>
<br>
<a href="src/VerifiableInference.sol"><img alt="Solidity 0.8.20 to 0.8.28" src="https://img.shields.io/badge/solidity-0.8.20%20to%200.8.28-363636?style=for-the-badge&logo=solidity&logoColor=white"></a>
<a href="foundry.toml"><img alt="Tested with Foundry" src="https://img.shields.io/badge/tested%20with-Foundry-FFBF00?style=for-the-badge"></a>
<a href="https://github.com/ethereum/ERCs/pull/2340"><img alt="Requires ERC-165 and EIP-712" src="https://img.shields.io/badge/requires-ERC--165%20%7C%20EIP--712-1B3BFF?style=for-the-badge"></a>

<p>
<a href="#quickstart"><b>Quickstart</b></a> ·
<a href="#how-it-works"><b>How it works</b></a> ·
<a href="#proof-size-and-gas-bounds"><b>Proof-size and gas bounds</b></a> ·
<a href="#limits"><b>Limits</b></a> ·
<a href="https://github.com/ethereum/ERCs/pull/2340"><b>ERC-8551 draft (PR #2340)</b></a> ·
<a href="https://ethereum-magicians.org/t/erc-8551-verifiable-inference-and-action-gating/30687"><b>Ethereum Magicians</b></a>
</p>

<img src="docs/assets/viag-architecture.svg" alt="VIAG architecture diagram showing InferenceClaim hashing into an EIP-712 claimDigest, verification via IInferenceVerifier or IAsyncInferenceVerifier returning AssuranceClass, and state transitions in IInferenceActionGate." width="100%">

</div>

Smart contracts increasingly act on offchain machine learning classifiers, risk models, and language models to screen bridge withdrawals, filter modular smart account executions, settle agentic escrows, and back onchain validation registries. Existing Ethereum proposals either tie verification to NFT minting ([ERC-7007](https://eips.ethereum.org/EIPS/eip-7007)), coordinate agent discovery while leaving the underlying proof check open ([ERC-8004](https://eips.ethereum.org/EIPS/eip-8004)), or hardcode mutable SNARK verification keys ([ERC-7992](https://eips.ethereum.org/EIPS/eip-7992)).

VIAG defines a minimal, proving-system-agnostic verification boundary extracted from the [Sekisho](https://github.com/Lucid-Computing/sekisho) prototype. One consumer contract works unchanged across direct SNARK circuits, recursive zkVM wrappers, multi-transaction batch aggregators, optimistic fraud-proof assertions, hardware enclaves, and institutional signers, while keeping every trust assumption explicit in contract logic.

- ERC-8551 draft specification: [ethereum/ERCs#2340](https://github.com/ethereum/ERCs/pull/2340)
- Discussion thread: [Ethereum Magicians](https://ethereum-magicians.org/t/erc-8551-verifiable-inference-and-action-gating/30687)
- Status: Draft ERC-8551 and un-audited Solidity reference contracts (`v0.1.0`)

> [!IMPORTANT]
> **Scope and non-claims.** Verifying an `InferenceClaim` establishes only that a committed model produced a committed output on a committed input under a committed numerical policy. It does not establish model recall, feature completeness, or resistance to adaptive offline search over public weights, and the reference contracts in [`src/reference/`](src/reference/) have not been independently audited; see [Limits](#limits).

## At a glance

| Property | Value | Conditions and source |
| --- | --- | --- |
| Canonical `claimDigest` cost | `66` gas (`KECCAK256` opcode) | `6 * 32 = 192` bytes (`INFERENCE_CLAIM_TYPEHASH` + five `bytes32` fields), Yellow Paper Appendix G (`30 + 6 * 6`) |
| Single-use `actionContext` cost | `54` gas (`KECCAK256` opcode) | `4 * 32 = 128` bytes (`ACTION_CONTEXT_TYPEHASH`, `chainId`, `consumer`, `actionId`), Yellow Paper Appendix G (`30 + 6 * 4`) |
| BN254 128-bit limb split overhead | `+6,150` gas on Groth16 | One extra public input: `ecMul` (`6,000`) + `ecAdd` (`150`) under EIP-1108; avoids `81.10%` `keccak256 >= r` overflow |
| Succinct sync verification (`256 B` Groth16) | `220,096` to `350,096` L1 tx gas | `100%` non-zero payload (`4,096` EIP-2028 calldata gas) + `195k` to `325k` execution + `21,000` base ([Table 1](#proof-size-and-gas-bounds)) |
| Frontier LLM sumcheck proof (`18.78 MB`) | `187.8M` to `751.2M` calldata floor gas | FlashProve Llama 4 Maverick (`18,780,000` B, commit `9e2bdd8`) under EIP-7623 (`10` to `40` gas/B): `11.19x` to `44.78x` EIP-7825's `16,777,216` tx cap |
| ERC-165 interface identifiers | `0x3479cc03`, `0x5f497785`, `0x3aa454ab` | `IInferenceVerifier`, `IAsyncInferenceVerifier`, and `IInferenceActionGate` ([`src/VerifiableInference.sol`](src/VerifiableInference.sol)) |

## Quickstart

Prerequisites: [Foundry](https://getfoundry.sh/) (`forge` 1.0+) and Python 3.10+. The repository has zero git submodules and runs offline after clone.

```sh
git clone https://github.com/AbdelStark/viag-erc.git && cd viag-erc
forge test -vv
make check
```

Expected output from `make check` (format check, build, unit + negative-control + stateful invariant suites, gas snapshot check, and repository hygiene check):

```text
Compiler run successful!
Ran 2 test suites: 46 tests passed, 0 failed, 0 skipped (46 total tests)
python3 scripts/check_hygiene.py
Hygiene check passed across 33 file(s).
```

## How it works

Full normative rules live in [ERC-8551 (ethereum/ERCs#2340)](https://github.com/ethereum/ERCs/pull/2340) and [`src/VerifiableInference.sol`](src/VerifiableInference.sol). VIAG separates verifiable inference into four composable layers:

1. Canonical `InferenceClaim` and EIP-712 `claimDigest`. A consumer contract constructs `(modelCommitment, inputCommitment, outputCommitment, policyCommitment, context)` from its own state and hashes it with `INFERENCE_CLAIM_TYPEHASH`. Splitting `inputCommitment` from `outputCommitment` supports both feed-forward tensor classifiers and causal token-sequence language models. Including `policyCommitment` pins quantization scales, lookup bit-widths, or greedy exact-match decoding rules so non-associative IEEE 754 floating-point reductions cannot flip outputs across hardware targets. `context` supports single-use action replay protection (`actionContext(consumer, actionId)`) and stateless content-addressed reuse (`bytes32(0)`). Because `claimDigest` equals EIP-712 `hashStruct(claim)`, hardware wallets, ERC-1271 multisigs, and TEE enclaves sign all five named commitments directly.
2. Machine-readable `AssuranceClass` taxonomy. `IInferenceVerifier.verifyInference(claimDigest, evidence)` executes via `STATICCALL` and returns `(bool valid, AssuranceClass assurance)` across `Unverified (0)`, `ValidityProof (1)`, `WrappedValidityProof (2)`, `Optimistic (3)`, `TeeAttested (4)`, and `SignerAttested (5)`. Distinguishing `ValidityProof` from `WrappedValidityProof` exposes the expanded trusted computing base of replaying a native C++ or Rust verifier inside a RISC-V zkVM wrapped in BN254 Groth16. Distinguishing `TeeAttested` and `SignerAttested` prevents an attestation from passing a gate configured for cryptographic validity proofs. Consumers enforce acceptable classes with a `uint8` bitmask check that always clears bit `0` (`Unverified`).
3. Synchronous `STATICCALL` core paired with `IAsyncInferenceVerifier`. Succinct SNARKs and signatures verify in one transaction through `IInferenceVerifier` (`0x3479cc03`). Multi-megabyte sumcheck/GKR proofs, EIP-4844 blob-backed fraud-proof assertions, and SHARP/STWO-style Merkle batch aggregators stage settlement across transactions on `IAsyncInferenceVerifier` (`0x5f497785`) and expose finalised claims through the exact same `verifyInference` call (`SLOAD` on empty `evidence` or `416`-byte ABI-encoded Merkle witnesses for `1,024`-claim batches).
4. Proof-gated action safety (`IInferenceActionGate`). Offchain GPU provers take seconds to hours and can stall or censor specific transactions. `IInferenceActionGate` (`0x3aa454ab`) and [`ReferenceWithdrawalGate.sol`](src/reference/ReferenceWithdrawalGate.sol) enforce five stateful invariants (`S1` to `S5`): snapshot canonical inputs and reserve vault liabilities (`reservedBalance`) at queue time; accept permissionless proof settlement keyed on `actionId` or `claimDigest` (never malleable proof bytes) before `deadline`; provide a permissionless `triggerFallback` transition after `deadline` preserving at least `minReviewPeriod`; and enforce `configDelay > 0` with per-action `configEpoch` isolation so governance updates cannot swap models or verifiers mid-flight.

Provers whose guest commits its own public values (prompt and reply hashes, a native model hash) rather than `claimDigest` use [`NativeValuesZkVmVerifier`](src/reference/NativeValuesZkVmVerifier.sol), which follows ERC-8551 `IInferenceVerifier` rule 4: it verifies the proof against the native values, checks the native model and policy against pinned values, rebuilds `claimDigest`, and fails unless it equals the caller's digest. [`InferenceVerifierRouter`](src/reference/InferenceVerifierRouter.sol) puts several provers behind one verifier address: it rebuilds `claimDigest` from the claim fields in `evidence` and forwards to the sub-verifier the owner registered for that claim's `modelCommitment`. Routes are set once and a revoked route fails closed, so the owner can stop a model's claims from verifying but cannot make a claim pass through another model's route. [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) maps every MUST and SHOULD of the draft to a test.

## Proof-size and gas bounds

All figures below apply Ethereum mainnet rules active after Pectra and Fusaka: [EIP-2028](https://eips.ethereum.org/EIPS/eip-2028) (`4` gas/zero byte, `16` gas/non-zero byte), [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) (`10` gas/token floor where `tokens = zero_bytes + 4 * nonzero_bytes`, binding at `40` gas/non-zero byte when `exec < 24 * nonzero_bytes + 6 * zero_bytes`), and [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825) (`2^24 = 16,777,216` single-transaction gas cap, `418,905` max non-zero calldata bytes; `131,072`-byte `devp2p` `txMaxSize`).

| Payload or route | Bytes (`N`, 100% NZ) | EIP-2028 gas | EIP-7623 floor | Typical `exec` gas | Total L1 tx gas (`21k + max`) | L1 calldata route |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| EIP-712 `SignerAttested` / `TeeAttested` (EIP-7951 `6,900` gas or `ecrecover`) | `65` | `1,040` | `2,600` | `8,000 - 30,000` | `30,040 - 52,040` | Synchronous `IInferenceVerifier` |
| BN254 Groth16 (`ValidityProof` or zkVM `WrappedValidityProof`) | `256` | `4,096` | `10,240` | `195,000 - 325,000` | `220,096 - 350,096` | Synchronous `IInferenceVerifier` |
| BN254 Plonk / Halo2-KZG (`ValidityProof`, e.g. EZKL) | `1,024` | `16,384` | `40,960` | `290,000 - 900,000` | `327,384 - 937,384` | Synchronous `IInferenceVerifier` |
| Small transparent STARK | `32,768` | `524,288` | `1,310,720` | `1,200,000 - 3,000,000` | `1,745,288 - 3,545,288` | Borderline synchronous |
| Mempool-ceiling STARK (`128 KiB` `txMaxSize`) | `131,072` | `2,097,152` | `5,242,880` | `2,500,000 - 5,000,000` | `5,263,880 - 7,118,152` | Batch via `IAsyncInferenceVerifier` |
| `1 MiB` GKR or STARK transcript | `1,048,576` | `16,777,216` | `41,943,040` | N/A | Exceeds `16,777,216` cap (`2.50x`) | Wrapper or `IAsyncInferenceVerifier` |
| `10 MiB` LLM sumcheck proof (DeepProve GPT-2) | `10,485,760` | `167,772,160` | `419,430,400` | N/A | Exceeds `16,777,216` cap (`25.00x`) | Wrapper or `IAsyncInferenceVerifier` |
| `18.78 MB` LLM sumcheck proof (FlashProve Maverick) | `18,780,000` | `300,480,000` | `751,200,000` | N/A | Exceeds `16,777,216` cap (`44.78x`) | Wrapper or `IAsyncInferenceVerifier` |

[EIP-4844](https://eips.ethereum.org/EIPS/eip-4844) blobs also route through `IAsyncInferenceVerifier`. One blob holds `4,096` BLS12-381 elements (`131,072` B gross, `126,976` B at `31` B/element, max `6` blobs/tx under EIP-7594) and prunes after `4,096` epochs (`18.20` days). Because `BLOBHASH` (`0x49`) exposes only a 32-byte commitment and precompile `0x0a` charges `50,000` gas per point evaluation, opening all `4,096` elements in Solidity would cost `204,800,000` gas (`12.21x` EIP-7825). Blobs therefore back optimistic bisection dispute games (`< 18.20` days) or single-point KZG-to-SNARK batch equivalence proofs.

## Limits

An accepted `InferenceClaim` is an execution integrity binding, not an AI safety guarantee:

- Execution soundness does not imply detector accuracy. A valid proof shows that committed weights emitted a specific output under a committed policy; precision, recall, and distribution shift remain empirical properties.
- Public weights allow offline adversarial search. When model weights are public, an attacker can test candidate transactions locally until finding an input that scores clean while still executing an exploit. Value-bearing contracts should pair proof-gated fast paths with rate limits, reserved-liability caps, and timelocked human review locks.
- `STATICCALL` cannot inspect verifier opcodes. EVM `STATICCALL` prevents state mutation, yet cannot check whether a configured `verifier` contract actually ran pairings or returned `(true, AssuranceClass.ValidityProof)` unconditionally. Governance must verify adapter bytecode before proposing updates behind `configDelay`.
- Calldata and blob payloads are public. Raw `output` bytes passed to `settleAction` and witness data posted in blobs are visible onchain unless commitments incorporate high-entropy offchain blinding salts.

## Relationship to Sekisho and adjacent ERCs

- [Sekisho](https://github.com/Lucid-Computing/sekisho) is the bridge withdrawal gate prototype whose architecture (`SekishoGate`, `PromptCodec`, `ZkVmVerifier`, `AttestedVerifier`, invariants `S1` to `S5`) informed VIAG.
- [ERC-8004](https://eips.ethereum.org/EIPS/eip-8004) coordinates agent identity, reputation, and validation calls (`validationResponse` logs a `0` to `100` `uint8` from `validatorAddress`). VIAG plugs underneath an ERC-8004 `validatorAddress` contract to verify the inference proof, enforce an acceptable `AssuranceClass` bitmask, and commit `claimDigest` and `assurance` into the validation record.
- [ERC-7579](https://eips.ethereum.org/EIPS/eip-7579) modular account validators/hooks can implement `IInferenceActionGate` to screen executions, and [ERC-7007](https://eips.ethereum.org/EIPS/eip-7007) NFT contracts can delegate `verify` to `IInferenceVerifier` with pinned model and policy commitments.

## Repository layout

| Path | Contents |
| --- | --- |
| [`src/VerifiableInference.sol`](src/VerifiableInference.sol) | Normative Solidity `^0.8.20` enums, `InferenceClaim`, `InferenceClaims` library, and ERC-165 interfaces |
| [`src/reference/`](src/reference/) | Modular reference contracts: `ZkVmWrappedVerifier` (action-bound claims: the proof binds `actionContext`), `NativeValuesZkVmVerifier` (rule 4 native public values, content-addressed claims with `context == 0`), `IProofBackend` (the one call both zkVM verifiers make; every proving system, SP1 included, gets an adapter such as `backends/Sp1Backend`), `InferenceVerifierRouter` (one address, one route per model), `Eip712SignerVerifier` (EOA and ERC-1271 signers), `AsyncSettlementVerifier`, and `ReferenceWithdrawalGate` |
| [`test/`](test/) | Offline Foundry unit, negative-control, fuzz, and stateful invariant (`S1` to `S5`) suites |
| [`docs/assets/viag-architecture.svg`](docs/assets/viag-architecture.svg) | Architecture diagram of claim hashing, verifier interfaces, and action gating |
| [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md) | ERC-8551 MUST and SHOULD traceability matrix to tests |
| [`docs/EXTENDING_PROOF_SYSTEMS.md`](docs/EXTENDING_PROOF_SYSTEMS.md) | How to add inner provers and alternative proving systems through backend adapters, without changing deployed contracts |
| [`docs/CONTEXT_BINDING.md`](docs/CONTEXT_BINDING.md) | Mermaid diagrams of how the zkVM verifiers bind `context`, and why a copied proof fails for another job |
| [`docs/SOUNDNESS_DESCRIPTOR.md`](docs/SOUNDNESS_DESCRIPTOR.md) | Soundness descriptor format published with each verifier deployment (`IInferenceVerifier` rule 5) |
| [`scripts/check_hygiene.py`](scripts/check_hygiene.py) | Deterministic check for dashes, smart quotes, banned phrases, and relative links |

## Development

`make check` runs every check CI executes (`forge fmt --check`, `forge build`, `forge test -vv`, `forge snapshot --check`, and `python3 scripts/check_hygiene.py`). See [CONTRIBUTING.md](CONTRIBUTING.md) for contributor guidelines and [AGENTS.md](AGENTS.md) for coding-agent rules.

## Citation

Use "Cite this repository" in the GitHub sidebar ([`CITATION.cff`](CITATION.cff)), or cite:

```bibtex
@software{bakhta2026viag,
  title   = {VIAG: Verifiable Inference and Action Gating for Ethereum},
  author  = {Bakhta, Abdelhamid},
  year    = {2026},
  version = {0.1.0},
  url     = {https://github.com/AbdelStark/viag-erc}
}
```

## Licence and security

Specification text, documentation, and Solidity code are dedicated to the public domain under [CC0 1.0 Universal](LICENSE.md), matching upstream `ethereum/ERCs` requirements. Report vulnerabilities privately according to [SECURITY.md](SECURITY.md).
