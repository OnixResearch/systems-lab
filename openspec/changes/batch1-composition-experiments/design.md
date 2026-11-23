# Design: Batch 1 composition experiments (`#1`–`#7`)

## Architectural Principles

1. **Pure deterministic Rust core (`unsafe_code = "forbid"`, zero external dependencies)**:
   - `Cargo.toml`, `Cargo.lock`, `flake.nix`, `flake.lock`, `evidence/bootstrap/*`, `tests/benchmark.rs`, and `tests/cli.rs` remain untouched.
   - All simulation, contract validation, reconciliation, fairness/routing evaluation, recovery modeling, storage classification, manifest verification, JSON encoding/parsing, and SHA-256 hashing live in pure library modules with zero ambient clocks, randomness, filesystem I/O, or network calls.
2. **Imperative shell (`src/main.rs`)**:
   - Preserves `systems-lab benchmark --out NEW_DIRECTORY` byte-for-byte.
   - Adds bounded subcommands (`serving-fixture`, `composition`, `throughput`, `fairness`, `recovery`, `storage`, `manifest-check`, `batch1-suite`) that write fresh output directories (never overwriting existing directories), emit structured JSON + Markdown reports + SHA-256 `manifest.json`, and create an empty `COMPLETE` marker strictly last.
   - Strips/forbids host-specific paths (`/home/`) and secrets from all emitted artifacts.

## Module Layout

| Module | Issue | Responsibility |
| --- | --- | --- |
| `src/sha256.rs` | `#7` | Pure Rust FIPS 180-4 SHA-256 digest computation (tested against NIST vectors). |
| `src/json.rs` | `#7` | Deterministic JSON serializer and strict structural parser/validator. |
| `src/evidence.rs` | `#7` | Versioned manifest (`systems-lab.manifest.v2`), `EvidenceValue<T>` (`Measured`/`Derived`/`Unknown`/`Unsupported`), `EvidenceClass`, artifact SHA-256 integrity verification, cohort compatibility checks, secret/path leak checks, non-overlapping cost accounting, and domain-separated memory-integrity (ECC) evidence fixtures. |
| `src/serving_fixture.rs` | `#1` | Controlled two-client shared-serving adapter contract (`inspect_capabilities`, `prepare_experiment`, `execute_request`, `observe_service`, `cleanup`), paired/counterbalanced cold/warm trials, delayed readiness, full queue, stale generation, cleanup failure, transfer-free soft-affinity/load-escape, and explicit `unavailable_external_runtime` separation. |
| `src/composition.rs` | `#2` | Exact Kiln/Lattice/Molten identity joins, resident deployment single-counting, no-model/hosted-API controls, read-only projection vs authoritative reservation races, multi-harness contract comparison (`Start`/`Invoke`/`Stop` + optional capability preflight + cancellation lifecycle + visibility vs enforcement), and read-only Lockstep cross-repo cohort drift preflight. |
| `src/throughput.rs` | `#3` | Frozen finite task corpus, independent output checker, full planned-population accounting, retry/duplicate-ack idempotency, measured-interval & `Unknown` cost coverage, zero-accepted-task handling, paired trials with practical thresholds, and multi-request agent trace replay with content-dependent branch guards. |
| `src/fairness.rs` | `#4` | Matched-budget workload families (`unequal-demand`, `heterogeneous-duration`, `staggered-arrivals`, `burst-overload`), campaign fairness arms (`task-count-rr`, `service-time-fair`, `owner-weighted-ref`), stale/missing/out-of-order observations, parent/child reservation debits, and heterogeneous capacity-normalized / length-aware / PAIR-like / conditional Dynamo KV-affinity dispatch arms with equal-capacity positive control. |
| `src/recovery.rs` | `#5` | ChaosControl run-profile admission & qualification gate, bounded fault schedules (intended vs observed), owner store reopen & reconciliation, Propolis cold-restart/same-host-restore/blocked-cross-host-handoff comparison with checkpoint format checks, and Secure Exclaves / revocation-checkpoint paired arms with independent sink inspection. |
| `src/storage.rs` | `#6` | Molten benchmark rail consumer across logical vs opaque cohorts, cold vs declared warm preparation, branch fan-out/mutation/replication/retention receipts, independent host observation (`Unknown` when absent), hard protected-object deletion rejection (`Pinned`/`Reachable`/`Quarantined`), and threshold-based recommendation (`retain-current` / `optimize-in-place` / `evaluate-shared-component`). |

## Evidence-Class Discipline

Every experiment report carries an explicit `evidence_class`:
- `synthetic_ticks`: Logical-tick discrete-event simulation (no wall-clock throughput).
- `bounded_contract_harness`: Deterministic device-free contract execution verifying invariants, failure modes, and schema joins.
- `replayed_observations`: Re-evaluation of recorded observation traces (distinct from live execution and system replay).
- `live_measurement`: Qualified physical execution with named instruments and clock uncertainty (not emitted by local device-free fixtures).
- `unavailable_external_runtime`: Explicit record when a required external runtime/host (Spark NixOS, ChaosControl KVM, Molten storage host, live Kiln/Lattice daemon, EDAC host) is absent.

## Integrity & Anti-Leak Invariants

- Every emitted evidence directory includes a `manifest.json` binding all sibling artifact files by SHA-256 and ends with an empty `COMPLETE` file written after all other files succeed.
- Manifest validation rejects missing files, tampered hashes, crossed run IDs, undeclared cohort mismatches, missing required capabilities, secret/credential substrings, and `/home/` path leaks.
- Validated evidence never grants execution, reservation, deletion, promotion, or release authority.
