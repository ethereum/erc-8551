# Sepolia fork suite

`FlashProveD1.fork.t.sol` checks two real SP1 Groth16 proofs against the reference zkVM verifiers and `InferenceVerifierRouter`, calling SP1's Groth16 verifier `0xb69f2584CBcFf99a58C4e7002E8b89Af54a6f4e2` directly (not SP1's owner-managed gateway), on a Sepolia fork. It is not part of `make check`: it needs network access and fixture files that are not in git.

## Fixtures

The suite reads three files from `test-fork/fixtures/`. The folder is listed in `.gitignore` and stays uncommitted for now, in line with the rule against binary proof artefacts in git. Whether to commit these files is still open.

| File | Content | Source |
| --- | --- | --- |
| `sepolia-D1.req` | Sekisho Sepolia request D1, 4,104 bytes, sha256 `eba3c7a7ace9370793d6653069801885ce76373e47eb90a1b742e0381bfda67e` | Lucid Computing's Sekisho release |
| `d1-native.json` | Prover output of the default guest build: `program_vkey`, `public_values` (128 bytes), `proof` (356 bytes) | viag-flashprove-wrapper, `viag-wrap prove` |
| `d1-wrapped.json` | Prover output of the `wrapped-digest` guest build: `program_vkey`, `public_values` (32 bytes), `proof` (356 bytes) | viag-flashprove-wrapper, `viag-wrap prove --extra 0x00..00` (context 0) |

`setUp` checks that each JSON file's `program_vkey` equals the key pinned in the test. `foundry.toml` grants read access to this folder only.

## Run

```sh
FOUNDRY_TEST=test-fork forge test --fork-url <sepolia rpc> --fork-block-number 12317755 -vv
```

The last recorded run used block 12317755: 7 tests passed (forge 1.10.1).

The native-values proof verifies only with `context = 0`. The wrapped proof was made with context 0, so `ZkVmWrappedVerifier`, which rebuilds the context as `actionContext(consumer, actionId)`, rejects it for every action (`test_WrappedVerifierRejectsZeroContextD1`). A wrapped proof that verifies needs a new wrap run with `--extra` set to `actionContext(consumer, actionId)` for one action. The gas tests use the native-values proof. Pinning a block needs an RPC that serves archive state; a public RPC without one only works without `--fork-block-number`.

Without a Sepolia fork, or without all three fixtures, every test is reported as skipped.
