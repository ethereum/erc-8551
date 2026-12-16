# ERC-8551 compliance matrix

This file maps every MUST and SHOULD in the [ERC-8551 draft](https://github.com/ethereum/ERCs/pull/2340) (`ERCS/erc-8551.md` at PR head `b50899560c5e7a4f7400cb2fc6f2d9a5030a5af5`) to the test that enforces it in this repository, or states why it does not apply. Update it in the same change as any rule, contract, or test.

Test names refer to [test/VerifiableInference.t.sol](../test/VerifiableInference.t.sol) unless prefixed `invariant_`, which refers to [test/ReferenceWithdrawalGate.invariant.t.sol](../test/ReferenceWithdrawalGate.invariant.t.sol).

## Canonical claim structure, digest, and field encoding

| Rule | Level | Evidence |
| --- | --- | --- |
| `claimDigest` equals EIP-712 `hashStruct` with the stated typehash values | MUST | `test_InterfaceIdsAndCanonicalVectors` (typehashes and vector `0x17a7...6852`) |
| Single-use claims use a non-zero `context` binding `chainId`, `consumer`, `actionId` | MUST | `testFuzz_ActionContextDomainSeparation`, `test_CrossContractReplayBlocked`. `ZkVmWrappedVerifier` rebuilds `context = actionContext(consumer, actionId)` from evidence, so a zero context, a context from another chain, or a proof for another action or consumer never verifies: `test_WrappedVerifierRequiresActionContext`, `test_WrappedVerifierRejectsZeroOrForeignContext` |
| Reusable claims set `context = bytes32(0)` | MUST | `test_ContextFreeReusableClaimsAndEip712MalleabilityAndFork`. `NativeValuesZkVmVerifier` takes `context` from evidence, which its proof does not cover, so it accepts only `context == 0`: `test_NativeValuesVerifierRejectsNonZeroContext` |
| Stateful gates require non-zero `context` or enforce `(input, output)` uniqueness | MUST | `ReferenceWithdrawalGate.claimDigestOf` always uses `actionContext`; `test_CrossContractReplayBlocked` |
| Commitments are computed in the proven computation or by the verifier, never copied from the prover | MUST | `test_NativeValuesAdapterClaimFieldMismatches`, `test_NativeValuesAdapterNativeValueTampering`, `test_ZeroInCircuitKeccakHalo2TensorClassifierEndToEnd` |
| `modelCommitment` covers every file the inner verifier reads | MUST | Deployment-time property. `NativeValuesZkVmVerifier` pins it at construction and never reads it from `evidence`; coverage is recorded in the [soundness descriptor](SOUNDNESS_DESCRIPTOR.md) |
| `inputCommitment` is checked against the input the inner verifier read | MUST | `test_NativeValuesAdapterClaimFieldMismatches` (wrong input fails) |
| `policyCommitment` covers every parameter the inner verifier checks | MUST | Deployment-time property, pinned as for `modelCommitment`; `test_NativeValuesAdapterNativeValueTampering` (unpinned native policy fails) |
| `outputCommitment` binds output length or terminating token | MUST | Guest-side or consumer-side property: an adapter cannot see the output length. `ReferenceWithdrawalGate` hashes the full output bytes and accepts only one-byte verdicts (`test_NegativeControlsVerdictActionChainAndMalleableReplay`); guests behind `NativeValuesZkVmVerifier` must hash the full canonical output, recorded in the [soundness descriptor](SOUNDNESS_DESCRIPTOR.md) |
| No unchecked `mod r` reduction; limbs `< r` or a hashed journal with at least 253 bits | MUST | `testFuzz_ToFieldLimbs128RoundtripAndScalarBounds`, `test_ZeroInCircuitKeccakHalo2TensorClassifierEndToEnd`; zkVM adapters pass a hashed public-values journal to the gateway |

## `IInferenceVerifier` (`0x3479cc03`)

| Rule | Level | Evidence |
| --- | --- | --- |
| Implements ERC-165 and `0x3479cc03` | MUST | `test_InterfaceIdsAndCanonicalVectors`, `test_NativeValuesAdapterRebuildsClaimDigest`, `test_RouterRoutesByClaimModel` |
| 1. `view` or `pure`; failure returns `(false, Unverified)` or reverts | MUST | Every reference verifier is `view`; negative controls across the suite; `test_ZkVmProofGasStarvationReverts` (zkVM adapters revert with `InsufficientProofGas` rather than report a starved valid proof as invalid); `test_RouterPassesProofGasStarvationThrough` (the router lets that revert through) |
| 2. Only supported non-zero classes on success; bit 0 of the mask is 0 | MUST | `test_ReferenceAssuranceMasksAndGracePeriod` (every reference verifier mask), `test_AssuranceSpoofingAndMaskEnforcement` (gate rejects `Unverified` and bit 0); `test_RouterEnforcesRouteMask` and `test_RouterRegistrationChecks` (the router rejects a route result outside the mask registered for it, and masks that are zero or set bit 0) |
| 3. Signatures over `\x19\x01 \|\| domainSeparator \|\| claimDigest` | SHOULD | `test_ContextFreeReusableClaimsAndEip712MalleabilityAndFork` (cross-chain replay fails) |
| 3. EIP-2 low-`s` bound for secp256k1 | MUST | `test_ContextFreeReusableClaimsAndEip712MalleabilityAndFork` (high-`s` fails) |
| 3. ERC-1271 contract signers | SHOULD | `test_Erc1271ContractSignerAttestation`; EOA and contract signers are registered separately, so code at an EOA (an EIP-7702 delegation) cannot sign for it: `test_DelegatedEoaCannotAttestThroughErc1271` |
| 4. Native public values: verify, recompute, check pins, rebuild, compare | MUST if used | `test_NativeValuesAdapterRebuildsClaimDigest`, `test_NativeValuesAdapterClaimFieldMismatches`, `test_NativeValuesAdapterNativeValueTampering` |
| 4. Never accept a claim or digest from `evidence` without recomputation | MUST | Same as above; `ZkVmWrappedVerifier` binds `abi.encode(claimDigest)` as the only public value and rebuilds `claimDigest` from the claim fields, consumer and action ID in `evidence` before checking the proof (`test_WrappedVerifierRequiresActionContext`); `InferenceVerifierRouter` rebuilds `claimDigest` from the claim fields in `evidence` before choosing a route (`test_RouterRouteCannotVouchForAnotherModel`) |
| 5. Publish a soundness descriptor with the deployment | SHOULD | [SOUNDNESS_DESCRIPTOR.md](SOUNDNESS_DESCRIPTOR.md); descriptors for `InferenceVerifierRouter` and its FlashProve route in `deployments/11155111.json` (addresses filled in at deployment). The descriptor's verifier version is enforced by the pinned `proofSelector`, which the constructors require to be non-zero: `test_ZkVmAdaptersEnforcePinnedProofSelector`, `test_ZkVmAdaptersRejectZeroProofSelector` |

Beyond the specification: both zkVM adapters forward at most `ZKVM_PROOF_GAS_LIMIT = 1,000,000` gas to the gateway, so a malformed proof costs the caller a bounded amount (`test_ZkVmProofGasIsCapped`; on a Sepolia fork at block 12317755, with SP1's Groth16 verifier called directly, a native-values D1 proof with one flipped byte costs 984,178 to 996,621 gas across 3,000,000, 10,000,000 and 100,000,000 forwarded (forge 1.10.1), `test_FlippedProofGasIsCapped` in `test-fork/`). Before the cap the same proof consumed 93,900,292 of 100,000,000 forwarded gas. When the gateway call fails and the gas left before it was too little to forward the full cap, the adapters revert with `InsufficientProofGas` instead of returning `(false, Unverified)`, because the failure may come from the caller's gas limit; the adapters encode the gateway calldata first and read the gas left only after that, right before a call that copies no return data, so the check holds for evidence of any size (`test_ZkVmProofGasStarvationWithLargeEvidence`) and for gateways with nested calls (`test_ZkVmProofGasStarvationReverts`, `test_ValidProofUnderLowGasIsNeverReportedInvalid` in `test-fork/`). A valid proof needs only the gas it uses (the native-values D1 proof verifies with 240,000 forwarded when SP1's Groth16 verifier is called directly, Sepolia fork block 12317755). A gateway address without code never verifies (`test_ZkVmCodelessGatewayNeverVerifies`). Gateways whose verification costs more than the cap need a different adapter.

Beyond the specification: `InferenceVerifierRouter` puts several provers behind one `IInferenceVerifier` address. It picks the sub-verifier registered for the claim's own `modelCommitment`, after rebuilding `claimDigest` from the claim fields in `evidence`. Routes are set once (`RouteExists` on a second registration, even after a revoke), and a revoked route fails closed (`test_RouterRoutesAreSetOnceAndRevokeFailsClosed`). Only the owner registers or revokes, and only contracts with code that claim `0x3479cc03` and declare a valid mask: nonzero, without bit 0, and without bits for classes that do not exist (`test_RouterRegistrationChecks`). A weak route registered for one model cannot vouch for another model's claims (`test_RouterRouteCannotVouchForAnotherModel`), and a third-party `ReferenceWithdrawalGate` can pin the router as its verifier (`test_RouterAsGateVerifier`). That each sub-verifier is immutable is an owner duty that code cannot check. Two duties fall on consumers. First, `supportedAssuranceClasses()` is the union over all routes, so a consumer must check its model's own route with `routeOf(model)`: a union check can pass for a model whose route never returns an allowed class (`test_RouterUnionMaskIsNotAPerModelCheck`). Second, the router owner can register or revoke a route at any time, outside the consumer's own config delay, so a consumer should pin only models with a live route and treat the router owner as a second admin. On a Sepolia fork at block 12317755, recording the D1 claim through the router used 266,620 gas per transaction against 256,007 sent straight to `NativeValuesZkVmVerifier` (Anvil 1.10.1 with Amsterdam gas rules, receipt `gasUsed`, 896 against 672 evidence bytes), so routing adds 10,613 gas. Those two figures predate pinning `VerifiedClaimLog` to one verifier; the latest rehearsal records D1 through the router for 266,280 gas.

## `IAsyncInferenceVerifier` (`0x5f497785`)

| Rule | Level | Evidence |
| --- | --- | --- |
| 1. `supportsInterface` returns true for `0x01ffc9a7`, `0x3479cc03`, `0x5f497785` | MUST | `test_InterfaceIdsAndCanonicalVectors` |
| 2. No `valid == true` while `None`, `Pending`, or `Disputed`; `Settled` agrees across both views | MUST | `test_AsyncOptimisticDisputeAnd416ByteMerkleBatch` asserts `Pending` and `Disputed` fail and `Settled` verifies. Agreement with `getSettlementStatus` holds by construction (`verifyInference` reads it) and has no separate assertion |
| 3. Batch-only verifiers may revert with `DirectInitiationUnsupported` | MAY | Not used: the reference supports both bonded and batch paths |
| 4. Optimistic verifiers enforce `resolvesAt > block.timestamp` and allow fraud proofs | MUST | Not applicable: the reference never reports `Optimistic`. `challengePeriod > 0` is enforced (`test_ReservedBalanceSolvencyAndSplitDrainDefense`) |
| 5. A designated dispute decider reports `SignerAttested` | MUST | `test_AsyncOptimisticDisputeAnd416ByteMerkleBatch` (bonded settlement is `SignerAttested`) |
| 6. Data availability for optimistic disputes | MUST if `Optimistic` | Not applicable, as for rule 4 |

Open point (raised upstream): `recordVerifiedBatch` lets a privileged aggregator record a batch as `ValidityProof` or `WrappedValidityProof` without on-chain batch proof validation. The spec's Reference Implementation section acknowledges this.

## `IInferenceActionGate` (`0x3aa454ab`)

| Rule | Level | Evidence |
| --- | --- | --- |
| Supports `0x3aa454ab` through ERC-165 | MUST | `test_InterfaceIdsAndCanonicalVectors` |
| 1. Snapshot `inputCommitment`, `deadline = queuedAt + gracePeriod` (`> 0`), and `configEpoch` at queue time | MUST | `test_ConfigTimelockAndEpochIsolation`, `invariant_S5_ConfigEpochImmutability`, `test_ReferenceAssuranceMasksAndGracePeriod` (`gracePeriod == 0` reverts) |
| 2. `claimDigestOf` reconstructs the digest `settleAction` verifies | MUST | `test_CleanFastPathAndSuspiciousLock`, `test_NegativeControlsVerdictActionChainAndMalleableReplay` |
| 2. Unknown action reports `None` and `claimDigestOf` reverts `ActionNotFound` | MUST | `test_UnknownActionAndInclusiveDeadline` |
| 3. Permissionless `settleAction` through `deadline` inclusive | MUST | `test_UnknownActionAndInclusiveDeadline`, `test_LivenessFallbackAndLateEscalationReviewWindow` |
| 3. Uses the queued epoch's verifier and mask; rejects invalid evidence and `Unverified` | MUST | `test_AssuranceSpoofingAndMaskEnforcement`, `test_ConfigTimelockAndEpochIsolation` |
| 3. Replay protection by status or claim identity, across evidence encodings | MUST | `test_NegativeControlsVerdictActionChainAndMalleableReplay`, `invariant_S4_SingleTerminalTransition` |
| 4. Permissionless `triggerFallback` once `block.timestamp > deadline`; terminal actions stay terminal | MUST | `test_LivenessFallbackAndLateEscalationReviewWindow`, `test_UnknownActionAndInclusiveDeadline`, `invariant_S4_SingleTerminalTransition` |
| 5. `configDelay > 0` and `configEpoch` increments on updates | MUST | `test_ReservedBalanceSolvencyAndSplitDrainDefense` (`configDelay == 0` reverts), `test_ConfigTimelockAndEpochIsolation`, `invariant_S5_ConfigEpochImmutability` |
