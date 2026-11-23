# Issue #16: Causal Fan-Out Backpressure vs Local Queue Controls

- **Evidence class**: `bounded_contract_harness` (external Syndicate broker: `unavailable_external_runtime`)
- **Matched aggregate caps**: events `8`, bytes `4096`, concurrency `2`, retries `2`
- **Derived outcomes**: quiet-source protection=`improvement`, no-fanout control=`regression`, cyclic deadlock exposed=`true`

| Scenario | Arm | Completed/Offered | Failed/Cancel | Rejected | Unfinished | Peak Events/Bytes | Quiet Wait | Tail Wait | Deadlock | Ledger OK |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `no_fan_out_control` | `local_queue_flow_control` | 4/4 | 0 | 0 | 0 | 2/512 | 0 | 0 | false | true |
| `no_fan_out_control` | `causal_source_credit_backpressure` | 4/4 | 0 | 0 | 0 | 3/768 | 2 | 1 | false | true |
| `expansion_burst_and_deep_fan_out` | `local_queue_flow_control` | 8/8 | 0 | 0 | 0 | 6/2560 | 0 | 4 | false | true |
| `expansion_burst_and_deep_fan_out` | `causal_source_credit_backpressure` | 8/8 | 0 | 0 | 0 | 6/2560 | 0 | 4 | false | true |
| `noisy_beside_quiet_source` | `local_queue_flow_control` | 10/10 | 0 | 0 | 0 | 8/3584 | 16 | 8 | false | true |
| `noisy_beside_quiet_source` | `causal_source_credit_backpressure` | 10/10 | 0 | 0 | 0 | 6/2560 | 10 | 11 | false | true |
| `slow_stalled_consumer_variable_payloads` | `local_queue_flow_control` | 2/3 | 0 | 1 | 0 | 2/4096 | 0 | 0 | false | true |
| `slow_stalled_consumer_variable_payloads` | `causal_source_credit_backpressure` | 3/3 | 0 | 0 | 0 | 2/2176 | 0 | 5 | false | true |
| `cancellation_queued_descendants_and_failed_branches` | `local_queue_flow_control` | 1/3 | 2 | 0 | 0 | 2/768 | 0 | 0 | false | true |
| `cancellation_queued_descendants_and_failed_branches` | `causal_source_credit_backpressure` | 1/3 | 2 | 0 | 0 | 2/768 | 0 | 0 | false | true |
| `cyclic_feedback_deadlock_probe` | `local_queue_flow_control` | 1/1 | 0 | 0 | 0 | 1/1024 | 0 | 0 | false | true |
| `cyclic_feedback_deadlock_probe` | `causal_source_credit_backpressure` | 0/1 | 0 | 0 | 1 | 1/1024 | 0 | 0 | true | true |

## Replayable accounting-bug counterexamples

All 4 injected accounting defects were caught by `verify_credit_ledger`.
