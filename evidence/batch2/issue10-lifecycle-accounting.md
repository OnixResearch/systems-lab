# Issue #10: Exclusive Lifecycle Accounting, Learning-Cycle Profile & Semantic Attribution

- **Evidence class**: `bounded_contract_harness` / `synthetic_ticks` / `replayed_observations`
- **External live physical trace**: `unavailable_external_runtime`
- **Priority policy**: `exclusive-priority-policy.v1` (`UnknownCoverage > Recovery > Cleanup > Checking > Execution > Preparation > QueueWait > IdleOther`)
- **Wall-clock throughput**: `unsupported` (logical ticks never convert to physical seconds)

## Exclusive Partition Conservation

| Trace | Class | Elapsed | Exclusive sum | Conserved | Unknown | Overlapping span sum | Complete claim allowed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `synthetic-task-lifecycle-v1` | `synthetic_ticks` | 32 | 32 | true | 0 | 32 | true |
| `replayed-owner-adapter-join-inf11-fab5-v1` | `replayed_observations` | 30 | 30 | true | 0 | 39 | true |
| `edge-duplicate-out-of-order-shared-v1` | `bounded_contract_harness` | 20 | 20 | true | 0 | 30 | true |
| `edge-missing-endpoint-unknown-coverage-v1` | `bounded_contract_harness` | 15 | 15 | true | 7 | 8 | false |
| `edge-clock-discontinuity-v1` | `bounded_contract_harness` | 15 | 15 | true | 5 | 5 | false |

## Low-Precision Learning-Cycle Profile (RSI #88)

| Cohort | Changed factor | Reached/Planned | Failed-to-target | Censored | Failed update/restore | Outcome |
| --- | --- | --- | --- | --- | --- | --- |
| `rsi88-bf16-baseline` | `baseline_precision_bf16` | 2/3 | 0 | 1 | 0 | `no_improvement` |
| `rsi88-fp4-mixed-precision` | `precision_recipe_fp4_only` | 1/3 | 1 | 0 | 1 | `inconclusive` |

## Optional Default-Off Offline Semantic Attribution (Eunomia)

| Source trace | Default off | Folded sum | Source exclusive sum | Reconciles | Unclassified ticks | Separate overlap sum |
| --- | --- | --- | --- | --- | --- | --- |
| `synthetic-task-lifecycle-v1` | true | 32 | 32 | true | 5 | 32 |
| `replayed-owner-adapter-join-inf11-fab5-v1` | true | 30 | 30 | true | 0 | 39 |
