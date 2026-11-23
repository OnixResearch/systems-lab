# Issue #20: Hansei Postmortem Tokio Diagnosis vs Logs & Native Stacks

- **Evidence class**: `bounded_contract_harness` (external Hansei Linux core runtime: `unavailable_external_runtime`)
- **Pinned Hansei**: `2f7defed998e3bd428261aaf0ef3d580c2360e8c` (`MPL-2.0`); seed toolchain preserved: `true`; derived diagnostic outcome: `improvement`

| Fixture | Runtime | Tool Arm | Discovered/Expected | Matched | Unclassified | Missing | Torn | False Deadlocks |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `channel_wait_multithread` | `multi_thread` | `ordinary_logs_and_native_stacks` | 2/4 | 1 | 1 | 2 | 0 | 0 |
| `channel_wait_multithread` | `multi_thread` | `hansei_postmortem_census_and_trace` | 4/4 | 4 | 0 | 0 | 0 | 0 |
| `timer_wait_current_thread` | `current_thread` | `ordinary_logs_and_native_stacks` | 1/3 | 1 | 0 | 2 | 0 | 0 |
| `timer_wait_current_thread` | `current_thread` | `hansei_postmortem_census_and_trace` | 3/3 | 3 | 0 | 0 | 0 | 0 |
| `lock_contention_multithread` | `multi_thread` | `ordinary_logs_and_native_stacks` | 2/4 | 1 | 1 | 2 | 0 | 0 |
| `lock_contention_multithread` | `multi_thread` | `hansei_postmortem_census_and_trace` | 4/4 | 4 | 0 | 0 | 0 | 0 |
| `deliberately_blocked_runtime_worker` | `multi_thread` | `ordinary_logs_and_native_stacks` | 4/4 | 2 | 2 | 0 | 0 | 0 |
| `deliberately_blocked_runtime_worker` | `multi_thread` | `hansei_postmortem_census_and_trace` | 4/4 | 4 | 0 | 0 | 0 | 0 |
| `benign_parked_idle_worker_control` | `multi_thread` | `ordinary_logs_and_native_stacks` | 2/2 | 1 | 1 | 0 | 0 | 1 |
| `benign_parked_idle_worker_control` | `multi_thread` | `hansei_postmortem_census_and_trace` | 2/2 | 2 | 0 | 0 | 0 | 0 |
| `mid_poll_torn_task_state_case` | `multi_thread` | `ordinary_logs_and_native_stacks` | 2/3 | 1 | 1 | 1 | 0 | 0 |
| `mid_poll_torn_task_state_case` | `multi_thread` | `hansei_postmortem_census_and_trace` | 3/3 | 2 | 0 | 0 | 1 | 0 |
