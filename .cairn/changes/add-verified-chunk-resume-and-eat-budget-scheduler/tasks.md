# Tasks

## Phase 1 — Chunk-Verified Resume & Dynamic Scheduler Arms
- [ ] Implement `ChunkVerifiedResume` transfer arm in `src/artifact_readiness.rs` recovering `corrupt`/`truncate`/`interrupt` faults with zero cache poisoning.
- [ ] Implement `eat_dynamic_topology_v1` and round-robin provider failover in `src/task_allocation.rs` and `src/causal_backpressure.rs` preserving `outstanding == issued - settled`.

## Phase 2 — Pinned Receipts & Verification
- [ ] Emit pinned `source_repo` + `source_revision` metadata in `src/main.rs`.
- [ ] Add regression tests covering fault recovery, credit conservation, and matched budgets; verify `cargo test` and `cargo clippy --all-targets -- -D warnings`.
