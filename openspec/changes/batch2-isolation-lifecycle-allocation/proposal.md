# Batch 2 isolation, lifecycle accounting, durability, readiness, tools, and allocation experiments (`#8`–`#14`)

## Why

Batch 1 (`#1`–`#7`) established bounded contract harnesses, identity joins, independent whole-task throughput accounting, fairness/routing comparisons, fault-recovery reconciliation, storage sharing receipts, and versioned evidence validation (`systems-lab.manifest.v2`). Batch 2 extends Systems Lab across seven higher-order composition and measurement boundaries — distributed serving (`#8`), Breakwater-style protected evaluation boundaries (`#9`), exclusive conserved lifecycle accounting (`#10`), matched-durability execution comparison (`#11`), phase-decomposed artifact readiness (`#12`), shell-vs-typed-native-tools comparison (`#13`), and budget-constrained task allocation with human-review accounting (`#14`) — while strictly keeping policy/simulation in pure deterministic Rust and keeping ownership boundaries intact.

## Hypotheses

1. **Distributed vs replicated serving (`#8`)**: Isolating topology (`single-host`, `independent-replicas`, `layer-split`, `ggml-rpc-tcp`, `rdma-fallback`, `tp2-nccl`) from quantization (`attention-4bit-only` on a single host) and requiring explicit observed transport proof prevents unverified RDMA labels, false cross-model scaling claims (`Qwen3.8-27B` vs `Qwen3.8-2.4T-A95B`), and invalid engine rankings across mismatched node counts (`TP2 Edge-LLM` vs `TP3 Hyperflare`).
2. **Protected evaluation boundary (`#9`)**: Freezing candidate bytes and evaluator closures before execution, separating authoring/execution/scoring identities, quiescing descendant processes, maintaining an observer-owned hash-chained journal, and checking typed outputs independently defeats evaluator shadowing, transient tamper-and-restore, TOCTOU substitution, surviving sidecars, forged reward files, cross-attempt replay, canary access, benchmark branching, and judge-waiver prose that exploit a vulnerable reference harness — while still accepting valid candidates and rejecting wrong ones.
3. **Exclusive lifecycle accounting (`#10`)**: Partitioning an observation window into mutually exclusive priority-selected categories (`sum(exclusive) == elapsed`) while keeping overlapping counters and resource-time integrals separate — and extending the policy to low-precision learning cycles (`RSI #88`) and default-off offline semantic cost attribution (Eunomia) — prevents double-counted wall time, hides no missing/discontinuous intervals (`UnknownCoverage`), and preserves non-reaching/failed runs.
4. **Molten–Golem matched-durability benchmark (`#11`)**: Gating timing comparisons behind a common semantic durability contract (keyed updates, duplicate op-ID idempotency, mid-acknowledgement and uncertain-outcome interruption, process restart, readback verification) rejects volatile in-memory and queue-acceptance-ack negative controls before any cross-system ranking is permitted.
5. **Phase-decomposed artifact readiness (`#12`)**: Separating all nine readiness phases (`queue_admission` through `cache_save_publication`), separating elapsed time from user/system CPU, retaining quantile/ECDF distributions alongside cold/warm and small-bytes/many-files controls, and testing phase-delay attribution prevents mean-hiding and misattributed compilation claims, including honest `no-go` optimization outcomes.
6. **Shell vs typed native tools (`#13`)**: Holding model, underlying binaries, permissions, budgets, and independent evaluator constant across matched single-worker, shared-service two-worker, and cold-vs-retained-session cohorts — with explicit false-success controls and strict cancellation-requested vs observed-termination separation — prevents conflating tool-PASS or warmer builds with independently accepted whole-task improvement.
7. **Task-allocation policies under compute and human-review budgets (`#14`)**: Charging allocator overhead (estimation, retrieval, scheduling, review) to the same non-fungible aggregate budget, enforcing allocator blindness to checker internals, separating human-review metrics (clarifications, outstanding reviews, calendar wait proxy, active effort, correctness) from retrospective research scoring, and testing equal-cost/equal-value and misleading-estimate controls exposes when marginal-value selection helps, shows no benefit, or fails promotion gates.

## Baseline, Held-Constant Factors, and Changed Factors

- **Baseline**: All seed (`shared-serving-v1`) and Batch 1 (`#1`–`#7`) artifacts, CLI commands, and 23 existing tests remain 100% preserved and byte-identical. Each Batch 2 experiment freezes an explicit baseline arm (e.g., `single-host-baseline`, `vulnerable-reference-harness`, `bf16-baseline`, `in-memory-volatile-control`, `cold-local`, `shell-surface`, `fifo-with-aging`).
- **Held-constant factors**: Frozen finite task/request/operation/workload corpora, pinned revisions/identities, matched aggregate budgets and limits, identical independent checkers, and deterministic ordering across compared arms.
- **Changed factor**: Declared topology or quantization arm (`#8`), evaluation boundary enforcement (`#9`), precision recipe or semantic classification view (`#10`), durable adapter durability/ack contract (`#11`), artifact layout/cache tier/injected phase delay (`#12`), tool surface or session retention (`#13`), or task-selection policy (`#14`).

## Bounds and Metric Populations

- Finite task/request/operation/interval counts (`1..=256`), finite attempt/retry bounds, finite horizons/windows, bounded event traces (`<= 512`), bounded artifact sizes (`<= 262_144` bytes), and bounded string identifiers (`1..=128` chars).
- Complete planned population conservation across every experiment: rejected, failed, timed-out, cancelled, unverified, unsupported, unresolved, censored, and unfinished outcomes remain in denominators and raw rows.
- Absent, unsupported, or stale measurements stay `Unknown` or `Unsupported` — never coerced to `0` or free capacity.

## Explicit Limitations

- All local runs execute in `bounded_contract_harness`, `synthetic_ticks`, or `replayed_observations` mode with zero live network, RDMA/RoCE fabric, GPU/Spark/Strix hosts, container/VM hypervisors, live Molten/Golem daemons, live Nix/hosted caches, live MCP/shell native toolchains, live LLM providers, or live human reviewers.
- External physical runtimes and unimplemented upstream producers are recorded explicitly as `unavailable_external_runtime`.
- Logical ticks and contract-harness durations never produce wall-clock `tasks/second`, `tok/s`, `ops/second`, or saved-human-minutes claims.
- Repeated deterministic runs establish local reproducibility only — never statistical replication, live system replay, security certification, or production policy promotion.
- Valid evidence records grant no execution, reservation, deletion, promotion, or release authority.
