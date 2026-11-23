# Issue #4: Admission, Fairness, Stale Observations & Heterogeneous Dispatch Report

- **Evidence class**: `bounded_contract_harness` (reference-policy fixtures; not live Kiln/PAIR/Dynamo execution)
- **Prefill/decode disaggregation**: `unsupported_deferred_no_rdma_prerequisite`

## Campaign fairness matrix (matched budgets)

| Family | Arm | Fairness unit | Completed/Planned | Expired |
| --- | --- | --- | --- | --- |
| `unequal-campaign-demand` | `task-count-round-robin` | `admitted_task_count` | 10/10 | 0 |
| `unequal-campaign-demand` | `service-time-fairness` | `cumulative_service_ticks` | 10/10 | 0 |
| `unequal-campaign-demand` | `owner-weighted-reference` | `weighted_dominant_share_local_reference_model` | 10/10 | 0 |
| `heterogeneous-task-duration` | `task-count-round-robin` | `admitted_task_count` | 7/7 | 0 |
| `heterogeneous-task-duration` | `service-time-fairness` | `cumulative_service_ticks` | 7/7 | 0 |
| `heterogeneous-task-duration` | `owner-weighted-reference` | `weighted_dominant_share_local_reference_model` | 7/7 | 0 |
| `staggered-arrivals` | `task-count-round-robin` | `admitted_task_count` | 6/6 | 0 |
| `staggered-arrivals` | `service-time-fairness` | `cumulative_service_ticks` | 6/6 | 0 |
| `staggered-arrivals` | `owner-weighted-reference` | `weighted_dominant_share_local_reference_model` | 6/6 | 0 |
| `burst-overload` | `task-count-round-robin` | `admitted_task_count` | 4/10 | 6 |
| `burst-overload` | `service-time-fairness` | `cumulative_service_ticks` | 4/10 | 6 |
| `burst-overload` | `owner-weighted-reference` | `weighted_dominant_share_local_reference_model` | 4/10 | 6 |

## Heterogeneous rollout & reference dispatch arms

| Pool | Policy | Accepted/Planned | Low-reward kept | Fallbacks | Escapes | Makespan (ticks) |
| --- | --- | --- | --- | --- | --- | --- |
| `equal-capacity-positive-control` | `round-robin` | 6/6 | 1 | 0 | 0 | 12 |
| `equal-capacity-positive-control` | `least-requests` | 6/6 | 1 | 0 | 0 | 12 |
| `equal-capacity-positive-control` | `capacity-normalized-pr30-ref` | 6/6 | 1 | 0 | 0 | 12 |
| `heterogeneous-rollout-pool` | `round-robin` | 6/6 | 1 | 0 | 0 | 38 |
| `heterogeneous-rollout-pool` | `least-requests` | 6/6 | 1 | 0 | 0 | 38 |
| `heterogeneous-rollout-pool` | `capacity-normalized-pr30-ref` | 6/6 | 1 | 0 | 0 | 11 |
| `heterogeneous-rollout-pool` | `length-aware-capacity-normalized` | 6/6 | 1 | 0 | 0 | 18 |
| `heterogeneous-rollout-pool` | `pair-reference-policy-fixture` | 6/6 | 1 | 0 | 0 | 38 |
| `heterogeneous-rollout-pool` | `dynamo-kv-affinity-reference` | 6/6 | 1 | 0 | 3 | 38 |
| `missing-capacity-fallback-control` | `capacity-normalized-pr30-ref` | 6/6 | 1 | 6 | 0 | 38 |
