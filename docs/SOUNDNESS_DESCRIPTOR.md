# Soundness descriptor

ERC-8551 `IInferenceVerifier` rule 5: a verifier SHOULD publish, with its deployment, a soundness descriptor that states the inner verifier or program commitment, the outer program verification key, any trusted setup, and the soundness level the inner system states (or that it states none). Consumers need not enforce the descriptor on-chain. Governance reads it before proposing a verifier behind `configDelay`.

Each deployment of a reference verifier records one JSON object per verifier address in `deployments/<chainId>.json`, next to its address and deployment transaction.

## Fields

| Field | Type | Meaning |
| --- | --- | --- |
| `verifier` | address | Deployed verifier contract |
| `contract` | string | Reference contract name, for example `NativeValuesZkVmVerifier` |
| `assuranceClass` | string | Class the verifier reports on success, for example `WrappedValidityProof` |
| `systemId` | string | Inner proving system and version, for example `zkvm-inference@b428baf` |
| `innerVerifierCommitment` | bytes32 or string | Commit or hash of the inner verifier or guest program source |
| `outerProgramVKey` | bytes32 | Verification key pinned in the contract (`programVKey` or `guestProgramVKey`) |
| `outerVerifier` | object | Address of the outer proof verifier (`verifier` when called directly, recommended; `gateway` when called through a router, with the router's owner or `none`), proof system (for example `SP1 Groth16 BN254`), version, and the 4-byte `proofSelector` pinned in the contract (never zero: the constructor rejects it) |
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
  "outerVerifier": { "verifier": "0x...", "proofSystem": "<for example SP1 Groth16 BN254>", "version": "<pinned version>", "proofSelector": "0x..." },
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
