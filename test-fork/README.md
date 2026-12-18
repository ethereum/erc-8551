# Sepolia fork suite

`FlashProveD1.fork.t.sol` checks three real SP1 Groth16 proofs against the reference zkVM verifiers and `InferenceVerifierRouter`, through `Sp1Backend` pinned to SP1's Groth16 verifier `0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2` (not SP1's owner-managed gateway), on a Sepolia fork. It is not part of `make check`: it needs network access and fixture files that are not in git.

## Fixtures

The suite reads three files from `test-fork/fixtures/`, plus an optional fourth. The folder is listed in `.gitignore` and stays uncommitted for now, in line with the rule against binary proof artefacts in git. Whether to commit these files is still open.

| File | Content | Source |
| --- | --- | --- |
| `sepolia-D1.req` | Sekisho Sepolia request D1, 4,104 bytes, sha256 `eba3c7a7ace9370793d6653069801885ce76373e47eb90a1b742e0381bfda67e` | Lucid Computing's Sekisho release |
| `d1-native.json` | Prover output of the default guest build: `program_vkey`, `public_values` (128 bytes), `proof` (356 bytes) | viag-flashprove-wrapper, `viag-wrap prove` |
| `d1-wrapped.json` | Prover output of the `wrapped-digest` guest build: `program_vkey`, `public_values` (32 bytes), `proof` (356 bytes) | viag-flashprove-wrapper, `viag-wrap prove --extra 0x00..00` (context 0) |
| `d1-wrapped-action.json` (optional) | Prover output of the `wrapped-digest` build for action 1 of the `ActionClaimLog` at `0xF16F21b9F34665Dc6f91f3cd312421881ba87DdC` on chain 11155111: `extra[0]` = `actionContext(log, 1)` = `0x37f0dd488a149c396b23933c1f5c282e49c58e12c4d915a935776eb6e1dd1c05`, `public_values` = claim digest `0x2ef72b394455bcf14d8dd64e73a13d8003a97c0003ba8bc49c530c525b25d923` | viag-flashprove-wrapper, `viag-wrap prove --extra <that context>`; the log address comes from `DeployActionBoundD1.deploy()` on an Anvil fork of Sepolia at block 12317755 |

`setUp` checks that each JSON file's `program_vkey` equals the key pinned in the test. `foundry.toml` grants read access to this folder only.

## Run

```sh
FOUNDRY_TEST=test-fork forge test --fork-url <sepolia rpc> --fork-block-number 12317755 -vv
```

The last recorded run used block 12317755: 9 tests passed (forge 1.10.1, 18 December 2026, through `Sp1Backend`), with proofs made on 16 December 2026.

The native-values proof verifies only with `context = 0`. The wrapped proof was made with context 0, so `ZkVmWrappedVerifier`, which rebuilds the context as `actionContext(consumer, actionId)`, rejects it for every action (`test_WrappedVerifierRejectsZeroContextD1`). `d1-wrapped-action.json` is that proof for one action. `test_ActionBoundD1RecordsOnceThroughRouter` records it in an `ActionClaimLog` through the router, once. The log's code is placed at the address the proof was made for with `vm.etch`, because the test deploys in a different order than the rehearsal. `test_ActionBoundD1NegativeControls` shows the same proof fails for action 2, in another log (SP1's verifier reverts with `ProofInvalid()`), and through the content-only route, and that the native proof fails with an action context. The gas tests use the native-values proof. Pinning a block needs an RPC that serves archive state; a public RPC without one only works without `--fork-block-number`.

Without a Sepolia fork, or without the three required fixtures, every test is reported as skipped; without `d1-wrapped-action.json`, the two action-bound tests are skipped.
