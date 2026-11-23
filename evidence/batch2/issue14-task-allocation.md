# Issue #14: Task-Allocation Policies Under Compute & Human-Review Budgets

- **Local execution class**: `bounded_contract_harness` (`local_reference_policy` arms)
- **Live agent / instrumented human-review study**: `unavailable_external_runtime` (calendar wait is an authored proxy, never saved human minutes)
- **Equal-cost / equal-value control outcome after allocator overhead**: `regression`

## Held-Out Final Cohort (`held-out-final-cohort-v1`)

| Policy | Accepted/Planned | Rejected | Deferred review | Blocked | Unfinished | Wait-stop | Realized value | Alloc overhead | Total compute | Recomputed match |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `fifo_with_aging` | 5/8 | 1 | 1 | 1 | 0 | 0 | 269 | 7 | 94 | true |
| `priority_deadline_dep_with_aging` | 5/8 | 1 | 1 | 1 | 0 | 0 | 269 | 14 | 101 | true |
| `estimated_marginal_value_v1` | 4/8 | 1 | 1 | 1 | 0 | 1 | 265 | 42 | 114 | true |

## Equal-Cost / Equal-Value Control (`equal-cost-equal-value-control-v1`)

| Policy | Accepted/Planned | Realized value | Alloc overhead | Total compute |
| --- | --- | --- | --- | --- |
| `fifo_with_aging` | 6/6 | 120 | 6 | 66 |
| `priority_deadline_dep_with_aging` | 5/6 | 100 | 12 | 62 |
| `estimated_marginal_value_v1` | 4/6 | 80 | 24 | 64 |
