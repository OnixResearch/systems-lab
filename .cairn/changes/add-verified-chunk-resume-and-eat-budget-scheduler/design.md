# Design: Chunk-Verified Resume, EAT Dynamic Topology, & Pinned Receipts

## 1. Chunk-Verified Resumable Transfer (`src/artifact_readiness.rs`)
- Model BLAKE3/`bao-tree` chunk digests and partial byte-range resume so mid-stream `corrupt`, `truncate`, and `interrupt` faults retry only unverified chunks, driving `failed_requests: 3 -> 0` with zero invalid cache pollution and tracking saved link bytes vs `direct` and whole-artifact `verified-cache`.

## 2. Dynamic Role Topology & Provider Failover (`src/task_allocation.rs`, `src/causal_backpressure.rs`)
- Add `AllocationPolicyKind::EatDynamicTopologyV1` switching worker roles deterministically on failure-rate spikes or throughput plateaus under strictly matched budgets.
- Add round-robin provider failover preserving `CreditLedgerEvent` conservation (`outstanding == issued - settled`) across fault injections.

## 3. Pinned Lab Receipts (`src/main.rs`)
- Record `source_repo = "OnixResearch/systems-lab"` and exact git SHA in `inputs.json`/`results.json` for `mneme lab ingest`.

## Verification Plan
- `cargo test` (`tests/batch1_experiments.rs`, `tests/batch1_cli.rs`, plus new unit/CLI tests) asserting 100% recovery on `corrupt`/`truncate`/`interrupt`, zero cache poisoning, strict credit conservation across failovers, and matched-budget invariance.
