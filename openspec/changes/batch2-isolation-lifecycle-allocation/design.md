# Design: Batch 2 isolation, lifecycle accounting, durability, readiness, tools, and allocation (`#8`–`#14`)

## Architectural Principles

1. **Pure deterministic Rust core (`unsafe_code = "forbid"`, zero external dependencies)**:
   - `Cargo.toml`, `Cargo.lock`, `flake.nix`, `flake.lock`, `evidence/bootstrap/*`, `evidence/batch1/*`, and all 23 existing tests remain untouched and byte-identical.
   - All Batch 2 models, validators, simulators, exclusive interval partitioners, adversarial boundary evaluators, durability contract checks, ECDF/quantile calculators, and report renderers live in pure library modules with zero ambient clocks, randomness, filesystem I/O, or network calls.
   - All emitted JSON uses `systems_lab::json::JsonValue` (sorted keys, integer/string/bool/null only, zero floating-point numbers) and SHA-256 digests from `systems_lab::sha256`.
2. **Imperative shell (`src/main.rs`)**:
   - Preserves `benchmark` and all Batch 1 subcommands byte-for-byte.
   - Adds bounded Batch 2 subcommands (`distributed-serving`, `protected-eval`, `lifecycle-accounting`, `durable-benchmark`, `artifact-readiness`, `native-tools`, `task-allocation`, `batch2-suite`) writing fresh output directories only (refusing to overwrite), emitting JSON + Markdown + SHA-256 `manifest.json`, scanning for forbidden secrets/`/home/` paths, and writing an empty `COMPLETE` marker strictly last.

## Module Layout

| Module | Issue | CLI Subcommand | Responsibility |
| --- | --- | --- | --- |
| `src/distributed_serving.rs` | `#8` | `distributed-serving` | Replicated vs ggml RPC TCP vs RDMA-proof/fallback vs TP2 comparison; isolated trusted-network gate; Qwen3.8-27B same-model vs Qwen3.8-2.4T-A95B byte-unit capacity/no-go feasibility stage; NVIDIA Spark TP2 Edge-LLM vs TP3 Hyperflare separate cohorts & unsupported preflight; two-Spark topology-vs-4bit-attention-quantization isolation arm. |
| `src/protected_eval.rs` | `#9` | `protected-eval` | Vulnerable reference harness vs owner-enforced separated evaluation boundary; frozen SHA-256 candidate/evaluator closure; identity separation & descendant quiescence/quarantine; observer-owned hash-chained journal; 11-case adversarial matrix (valid + wrong-with-convincing-logs + 9 attacks including transient tamper-and-restore and TOCTOU substitution); fresh-scorer re-evaluation vs execution separation. |
| `src/lifecycle_accounting.rs` | `#10` | `lifecycle-accounting` | Fursoy-style exclusive priority interval partition with strict `sum(exclusive) == elapsed` conservation; separate overlapping counters & resource-time integrals; edge-case traces (coincident, nested, duplicate/out-of-order, missing endpoints, clock discontinuity, shared deployment); Inference #11 + Fabric #5 joined trace; RSI #88 low-precision learning-cycle profile with censored/failed-to-target preservation; Eunomia default-off offline semantic folded-stack attribution reconciling 100% with exclusive totals. |
| `src/durable_benchmark.rs` | `#11` | `durable-benchmark` | Pinned single-host process-restart Molten–Golem contract benchmark; keyed updates, duplicate op-ID idempotency, mid-ack & uncertain-outcome interruption, restart, readback verification; in-memory volatile & queue-acceptance-ack negative controls; cohort/artifact/warm-state rejection; Aspen structural cross-runtime ranking guard; later-comparator pointer note (Rivet + Pi Durable excluded from this issue's arms). |
| `src/artifact_readiness.rs` | `#12` | `artifact-readiness` | 9-phase artifact readiness decomposition (`queue_admission` through `cache_save_publication`) with `Unknown` for missing phases; exclusive conservation via `#10`; elapsed vs user/system CPU separation; small-bytes/many-files, cold/warm, remote-tier, cache-miss, and injected-phase-delay controls; exact integer median/tail/ECDF summaries; runner-mix rejection; predeclared optimization threshold with explicit `no-go` case. |
| `src/native_tools.rs` | `#13` | `native-tools` | Shell surface vs qualified typed native tools over frozen binaries/permissions/evaluator; counterbalanced `AB`/`BA` ordering; silent substitution & hidden-warmup rejection; 3 separate cohorts (`single_worker_fresh`, `two_workers_shared_service`, `cold_vs_retained_session`); lifecycle faults enforcing `cancellation_requested != observed_termination != released_capacity`; misleading tool-PASS & unrelated-setup-failure false-success controls; performance-repair correctness-before-benchmarking discipline. |
| `src/task_allocation.rs` | `#14` | `task-allocation` | Fixed-budget comparison of `fifo_with_aging`, `priority_deadline_dep_with_aging`, and `estimated_marginal_value_v1` (with `wait_stop`) labeled as `local_reference_policy`; non-fungible compute/attempt/review budgets with allocator overhead charged to the same aggregate budget; allocator blinding check; 6 required workload/feedback archetypes + equal-cost/equal-value control + separate tuning/held-out cohorts; separated human-review metrics & retrospective scoring; source-bound decision log with exact recomputation check & promotion-gate failure enforcement. |

## Evidence-Class and Anti-Leak Discipline

- Every report explicitly declares `evidence_class` (`bounded_contract_harness`, `synthetic_ticks`, `replayed_observations`) and marks external physical systems `unavailable_external_runtime`.
- All physical throughput metrics (`tok/s`, `tasks/s`, `ops/s`, saved human minutes) remain `Unsupported`/`Unknown` locally.
- Every emitted artifact passes `scan_for_forbidden_content` (<= 262,144 bytes, zero `/home/` paths, zero secret substrings). Synthetic canaries in `#9` use clearly synthetic markers (`SYNTHETIC-CANARY-*`).
- Retained evidence lives under `evidence/batch2/` with SHA-256 `manifest.json` and 0-byte `COMPLETE` marker written strictly last.
