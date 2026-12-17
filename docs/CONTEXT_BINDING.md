# Context binding in the zkVM verifiers

The two zkVM reference verifiers differ in one thing: whether the proof fixes the claim's `context`. That decides whether a proof made for one job can be replayed for another job, another consumer, or another chain.

| Verifier | What the SP1 program publishes | Accepted `context` | Use it for |
| --- | --- | --- | --- |
| [`NativeValuesZkVmVerifier`](../src/reference/NativeValuesZkVmVerifier.sol) | `abi.encode(model, policy, input, output)` | `bytes32(0)` only | Content-addressed claims, or claims whose input already names the action (as Sekisho's prompt does) |
| [`ZkVmWrappedVerifier`](../src/reference/ZkVmWrappedVerifier.sol) | `claimDigest`, with `context = actionContext(consumer, actionId)` hashed in | `actionContext(consumer, actionId)` only | Claims bound to one action on one consumer and chain |

## Content-addressed claims

The proof covers the four claim fields but not `context`. Anyone could edit a `context` in `evidence`, so the verifier accepts only zero, and the claim means "this model gave this output for this input", with no job attached.

```mermaid
flowchart LR
    subgraph OFF["Off-chain (prover)"]
        P1["FlashProve proof<br/>of inference A"] --> G1["SP1 program<br/>(default build)"]
        G1 --> PV["public values:<br/>model, policy,<br/>input, output"]
    end
    subgraph ON["On-chain"]
        C1["Consumer<br/>claimDigest with<br/>context = 0"] --> V1
        PV --> E1["evidence:<br/>publicValues, context = 0, proof"] --> V1["NativeValuesZkVmVerifier<br/>1. model, policy match pins<br/>2. context == 0<br/>3. rebuilt digest == claimDigest<br/>4. SP1 proof over public values"]
        V1 --> R1(["true, WrappedValidityProof"])
    end
```

## Action-bound claims

The consumer builds `context` from its own state: `block.chainid`, its own address and its own job ID. The prover hashes the same context into the digest it publishes, so the proof is fixed to that job when it is made. The verifier never looks up jobs: it rebuilds the digest from the fields in `evidence` and compares it with the consumer's.

```mermaid
flowchart LR
    subgraph OFF["Off-chain (prover)"]
        P2["FlashProve proof<br/>of inference A"] --> G2["SP1 program<br/>(wrapped-digest build)"]
        X["--extra actionContext(<br/>consumer, job ABC)"] --> G2
        G2 --> D2["public value:<br/>claimDigest for job ABC"]
    end
    subgraph ON["On-chain"]
        C2["Consumer, settling job ABC<br/>context = actionContext(<br/>address(this), ABC)<br/>claimDigest"] --> V2
        D2 --> E2["evidence: model, input, output,<br/>policy, consumer, actionId, proof"] --> V2["ZkVmWrappedVerifier<br/>1. rebuild digest with<br/>actionContext(consumer, actionId)<br/>2. rebuilt == claimDigest<br/>3. SP1 proof over claimDigest"]
        V2 --> R2(["true, WrappedValidityProof"])
    end
```

## Why a copied proof fails

The submitter writes `evidence`, but every field in it must hash to the digest the consumer computed, and the proof fixes the digest it was made for.

```mermaid
flowchart TD
    A["Attacker copies the job ABC proof<br/>and submits it for job XYZ"] --> B["Consumer computes<br/>claimDigest(XYZ) from its own state"]
    B --> C{"evidence says<br/>actionId = XYZ?"}
    C -- yes --> D["Rebuilt digest matches claimDigest(XYZ),<br/>but the proof fixes claimDigest(ABC)"] --> F(["SP1 proof fails:<br/>false, Unverified"])
    C -- "no, says ABC" --> E["Rebuilt digest is claimDigest(ABC),<br/>not claimDigest(XYZ)"] --> G(["Digest check fails:<br/>false, Unverified"])
```

The same holds for another consumer address or another chain ID, since both are inside `actionContext`.

## What this does not cover

- Whoever holds the inner FlashProve proof can run the SP1 program again with another job's context. That costs an SP1 run (about 72 s for the D1 proof on our internal H100, measured during the D1 wrap run), not a new inference proof. Only putting the action inside the prompt, as Sekisho does, ties the inference proof itself to one job.
- A consumer must still settle each action once and pay the job's provider rather than `msg.sender`.
