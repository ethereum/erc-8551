# Soundness descriptor

ERC-8551 `IInferenceVerifier` rule 5: a verifier SHOULD publish, with its deployment, a soundness descriptor that states the inner verifier or program commitment, the outer program verification key, every contract it calls to check a proof (by address and version), any trusted setup, and the soundness level the inner system states (or that it states none). Consumers need not enforce the descriptor on-chain. Governance reads it before proposing a verifier behind `configDelay`.

Each deployment of a reference verifier records one JSON object per verifier address in `deployments/<chainId>.json`, next to its address and deployment transaction.

The file also records `sourceCommit`: the git tag and commit on `main` that every contract in it was built from. That commit's `foundry.toml` holds the compiler settings, so anyone can rebuild there and compare the bytecode, or compare it with the source verified on Etherscan.

## Fields

| Field | Type | Meaning |
| --- | --- | --- |
| `verifier` | address | Deployed verifier contract |
| `contract` | string | Reference contract name, for example `NativeValuesZkVmVerifier` |
| `assuranceClass` | string | Class the verifier reports on success, for example `WrappedValidityProof` |
| `systemId` | string | Inner proving system and version, for example `zkvm-inference@b428baf` |
| `innerVerifierCommitment` | bytes32 or string | Commit or hash of the inner verifier or guest program source |
| `outerProgramVKey` | bytes32 | Program identifier pinned in the verifier (`programId`): an SP1 program key, a RISC Zero image ID, or another proving system's equivalent |
| `backend` | object | The `IProofBackend` adapter the verifier pins: its address and contract, the gas limit it declares (`maxVerifyGas`), and the vendor verifier it calls (`verifier`, pinned directly; never a vendor router), with proof system (for example `SP1 Groth16 BN254`), version, the 4-byte proof selector the adapter pins if the vendor has one, and any pause owner |
| `trustedSetup` | string | Ceremony or setup the outer and inner proofs rely on, or `none` |
| `statedSoundness` | string | Soundness the inner system states, with its source, or `none stated` |
| `modelCommitment` | object | The pinned value and the preimage fields (`systemId`, `innerVerifierCommitment`, `nativeModelCommitment`, `pinnedFilesHash`) with the list of pinned files |
| `policyCommitment` | object | The pinned value and every parameter it covers |
| `outputEncoding` | string | How `outputCommitment` binds the output length or terminating token |
| `contextScope` | string | `content` (the verifier accepts only `context == 0`, as `NativeValuesZkVmVerifier` does) or `action` (the proof binds `context = actionContext(consumer, actionId)`, as `ZkVmWrappedVerifier` does) |

## Example (illustrative, not a deployment)

```json
{
  "verifier": "0x0000000000000000000000000000000000000000",
  "contract": "NativeValuesZkVmVerifier",
  "assuranceClass": "WrappedValidityProof",
  "systemId": "zkvm-inference@b428baf",
  "innerVerifierCommitment": "b428baf966918c88d967ab99ba1d1b359343deef",
  "outerProgramVKey": "0x...",
  "backend": {
    "address": "0x...",
    "contract": "<for example Sp1Backend>",
    "maxVerifyGas": 1000000,
    "verifier": "0x...",
    "proofSystem": "<for example SP1 Groth16 BN254>",
    "version": "<pinned version>",
    "proofSelector": "0x...",
    "pauseOwner": "none"
  },
  "trustedSetup": "<ceremony or setup, or none>",
  "statedSoundness": "<soundness the inner and outer systems state, with source, or none stated>",
  "modelCommitment": {
    "value": "0x...",
    "nativeModelCommitment": "<native model identifier the guest reports>",
    "pinnedFiles": ["<every file the inner verifier reads>"]
  },
  "policyCommitment": { "value": "0x...", "covers": ["<every parameter the inner verifier checks>"] },
  "outputEncoding": "keccak256 over the full canonical reply token bytes",
  "contextScope": "content"
}
```
