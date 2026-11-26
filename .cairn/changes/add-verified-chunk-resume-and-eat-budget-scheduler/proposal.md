# Why

Cross-vault reconciliation linked three live signals to `OnixResearch/systems-lab`:

1. **`onix-labs-mneme` `fabric-lab/shared-link-v1` blockers:** Both `arm:direct` and `arm:verified-cache` fail `3/9` requests (`corrupt`, `truncate`, `interrupt` after 2 bytes) because whole-payload validation has zero chunk-level verification or partial resume.
2. **EAT dynamic topology (`rsi-lab-mneme/10-wave-m-swarm-cuda-optimization-and-eat.adoc`):** Dynamic worker-role reallocation outperformed static fixed-role allocation under strictly matched budgets (`11.59x` vs `5.32x`), and ARTEX (`onix-insights-mneme/12`) requires multi-provider round-robin failover without dropping in-flight work.
3. **Unpinned receipts:** `systems-lab/first-baseline` in `onix-labs-mneme` is currently `@unpinned` (`targetRepo: null`).

# What Changes

- Add a `ChunkVerifiedResume` arm to `src/artifact_readiness.rs` modeling BLAKE3/`bao-tree` chunk verification + partial resume across `corrupt`/`truncate`/`interrupt` faults.
- Add an `eat_dynamic_topology_v1` policy arm and ARTEX round-robin provider failover arm in `src/task_allocation.rs` and `src/causal_backpressure.rs` preserving lifecycle credit conservation (`outstanding == issued - settled`).
- Pin `source_repo` and exact git `source_revision` on emitted `mneme.lab-run.v1` receipts in `src/main.rs`.
