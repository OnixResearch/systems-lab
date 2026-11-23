# Batch 1 composition experiments (`#1`–`#7`)

## Why

The seed benchmark (`shared-serving-v1`) demonstrates deterministic queueing mechanics in synthetic logical ticks under exact simulated capacity. To evaluate real system composition across Onix owners (Kiln, Lattice, Molten, Inference Lab, Spark NixOS, ChaosControl, Animus) without creating a production scheduler, router, runtime, storage engine, or acceptance authority, Systems Lab needs bounded, pure-Rust contract harnesses, measurement/reconciliation models, and versioned evidence validation covering issues `#1` through `#7`.

## Hypotheses

1. **Controlled shared serving (`#1`)**: Replacing assumed capacity with an explicit disposable serving adapter that separates capability inspection, preparation, request execution, readiness/generation observation, and cleanup surfaces delayed readiness, queue saturation, stale generations, and cleanup failures that exact-capacity simulation hides.
2. **Owner composition (`#2`)**: Enforcing exact Kiln/Lattice/Molten identity joins, separating read-only readiness projections from authoritative reservations, comparing bounded multi-harness contracts, and running read-only cross-repo cohort drift preflights prevents double-counted resident allocations, fabricated GPU reservations, silent substitution, and unexamined revision drift.
3. **Accepted whole-task throughput & total cost (`#3`)**: Decoupling independent task checking from backend success claims, deduplicating retries/acknowledgements, preserving complete planned populations, distinguishing multi-request agent trace replay from independent correctness, and keeping unknown costs explicit prevents inflated useful-throughput claims.
4. **Admission, fairness, stale observations & heterogeneous dispatch (`#4`)**: Under matched offered demand, service envelopes, and aggregate budgets, exposing task-count vs service-time vs owner-weighted fairness, injecting stale/missing/out-of-order observations and reservation races, and comparing round-robin, least-requests, capacity-normalized, length-aware, PAIR-like, and conditional KV-affinity reference arms reveals when dispatch policy alters tail wait or wasted attempts — including valid no-benefit or inconclusive outcomes.
5. **Fault recovery, replay & revocation cohorts (`#5`)**: Separating ChaosControl profile validity from host execution and replay, reconciling owner stores before retrying uncertain post-effect attempts, enforcing checkpoint format compatibility across cold-restart/restore/handoff arms, and independently inspecting sinks across revocation/checkpoint cohorts exposes residual access, stale completions, and premature capacity release.
6. **Storage sharing & retention (`#6`)**: Consuming Molten world-benchmark receipts across distinct logical and opaque cohorts while keeping host physical instrumentation separate and rejecting deletion of pinned/reachable/quarantined objects produces an honest retain-current/optimize-in-place/evaluate-shared-component decision without granting deletion authority.
7. **Versioned evidence manifests & validation (`#7`)**: Binding revisions, limits, cohorts, instruments, clock basis, SHA-256 artifact digests, and optional domain-separated hardware memory-integrity observations (capability vs enabled mode vs error observations) ensures incomplete publications, tampered artifacts, secret/path leaks, and undeclared cohort mismatches are rejected deterministically.

## Baseline, Held-Constant Factors, and Changed Factors

- **Baseline**: The existing seed `shared-serving-v1` simulation and `benchmark` CLI remain byte-identical. Each new experiment defines an explicit frozen baseline arm (e.g., `fixed-baseline`, `independent-copy`, `round-robin`, `unchanged-authorized-control`).
- **Held-constant factors**: Frozen finite task/job/dataset corpora, pinned model/tokenizer/adapter/policy identities, identical aggregate worker/service/queue/attempt/deadline/resource budgets, preparation state (or declared as an explicit factor), and deterministic ordering across arms.
- **Changed factor**: The declared policy, adapter contract, fault injection boundary, revocation/recovery arm, or storage sharing layout under test.

## Bounds and Metric Populations

- Finite task/job counts (`1..=256`), finite attempt/retry bounds, finite horizons/windows, finite event trace caps, and bounded string identifiers (`1..=128` chars) with zero unbounded logs.
- Every rate, average, or makespan preserves the full planned population (`completed/accepted + rejected + failed + timed_out + cancelled + unverified + unresolved + unfinished = planned`).
- Absent, unsupported, or stale measurements stay `Unknown` or `Unsupported` — never coerced to `0` or free capacity.

## Explicit Limitations

- All local runs in this repository execute in `bounded_contract_harness` or `synthetic_ticks` mode with zero live network, GPU, KVM/ChaosControl host, Spark container, Molten host storage, or Linux EDAC hardware probing.
- External live runtimes are recorded explicitly as `unavailable_external_runtime` rather than fabricated.
- Logical ticks and contract-harness durations never produce wall-clock `tasks/second` claims.
- Repeated deterministic runs validate local reproducibility only — never statistical replication or live system replay.
- Valid evidence records grant no execution, reservation, deletion, promotion, or release authority.
