# Systems Lab Batch 2 (`#8`–`#14`) Bounded Contract Evidence

All artifacts in this directory were generated deterministically in pure dependency-free Rust (`unsafe_code = "forbid"`).

- **Local execution class**: `bounded_contract_harness` / `synthetic_ticks` / `replayed_observations`
- **External live runtimes**: `unavailable_external_runtime` (DGX Spark/Strix hosts, RoCE/NCCL fabric, OS/container/VM hypervisors, live Molten/Golem daemons, live Nix/hosted cache tiers, live MCP/shell native toolchains, live Campaign/Mneme/Kiln daemons, and instrumented human-review studies are not attached in this workspace and stay strictly separate from contract evidence)
- **Wall-clock throughput**: `unsupported` (logical ticks never convert to `tok/s`, `tasks/second`, `ops/second`, or saved human minutes)
- **Authority**: A valid evidence bundle grants no execution, reservation, deletion, promotion, or release authority.

## Retained artifacts

| Issue | JSON artifact | Markdown summary | Scope |
| --- | --- | --- | --- |
| `#8` | `issue8-distributed-serving.json` | `issue8-distributed-serving.md` | Replicated vs ggml RPC TCP/RDMA-fallback vs TP2, isolated trusted network, Qwen3.8-27B vs 2.4T-A95B byte-unit no-go feasibility, Spark TP2 Edge-LLM vs TP3 Hyperflare preflight, two-Spark topology vs 4-bit attention quantization isolation |
| `#9` | `issue9-protected-eval.json` | `issue9-protected-eval.md` | Vulnerable reference harness vs owner-enforced separated evaluation boundary, SHA-256 freeze, descendant quiescence/quarantine, observer hash-chained journal, 11-case adversarial matrix, fresh-scorer re-evaluation |
| `#10` | `issue10-lifecycle-accounting.json` | `issue10-lifecycle-accounting.md` | Exclusive priority interval partition (`sum(exclusive) == elapsed`), edge-case traces (duplicates, out-of-order, missing endpoints, clock discontinuity, shared deploy), Inference #11 + Fabric #5 join, RSI #88 low-precision learning-cycle profile, Eunomia default-off semantic folded-stack export |
| `#11` | `issue11-durable-benchmark.json` | `issue11-durable-benchmark.md` | Single-host process-restart Molten–Golem durability contract, mid-ack & uncertain-outcome interruption, duplicate op-ID idempotency, volatile & queue-ack negative controls, structural cross-runtime ranking guard |
| `#12` | `issue12-artifact-readiness.json` | `issue12-artifact-readiness.md` | 9-phase readiness decomposition (`Unknown` missing phases), `#10` exclusive conservation, elapsed vs CPU separation, small-bytes/many-files + cold/warm + injected-delay controls, integer quantiles/ECDF, honest `no-go` optimization gate |
| `#13` | `issue13-native-tools.json` | `issue13-native-tools.md` | Shell vs qualified typed native tools over frozen binaries/evaluator, substitution/warmup rejection, 3 separate cohorts, cancellation vs termination vs capacity release reconciliation, false-success controls, performance-repair gate |
| `#14` | `issue14-task-allocation.json` | `issue14-task-allocation.md` | `fifo_with_aging`, `priority_deadline_dep_with_aging`, `estimated_marginal_value_v1` (`wait_stop`) under non-fungible budgets charging allocator overhead, blinding, feedback & equal-cost controls, separated human-review & retrospective metrics, decision-log recomputation, promotion-gate failures |
