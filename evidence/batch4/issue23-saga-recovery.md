# Issue #23: Saga Compensation & Crash Recovery (Explicit State Machine vs Pinned Steno)

- **Evidence class**: `bounded_contract_harness` (live Steno/OS crash runner: `unavailable_external_runtime`)
- **Pinned references**: `oxidecomputer/steno` @ `9c9f511d7dbabce23c0a7de52e3f1b4c2309e2ac` (`Apache-2.0`); `OnixResearch/lattice` @ `c6da59566a896f432f8c3a8f419033364e376cf2` & `lattice#17`
- **Action graph**: `allocate -> attach -> publish` over experiment-owned scratch resources

## Runner Logical Work & Outcome Summary

| Runner | Planned | Forward Calls | Undo Calls | Log Writes | Retries | Negative Controls Exposed |
| --- | --- | --- | --- | --- | --- | --- |
| `explicit_reference_state_machine` | 11 | 25 | 8 | 43 | 6 | 3/3 |
| `pinned_steno_contract_runner` | 11 | 25 | 8 | 64 | 6 | 3/3 |

## Case Results (Pinned Steno Contract Runner)

| Case | Mode | Outcome | Observer Held | Checker Clean |
| --- | --- | --- | --- | --- |
| `case-01-nominal-forward` | `pure_event_log_prefix_replay` | `succeeded` | true | true |
| `case-02-duplicate-delivery-ack-loss` | `process_restart_with_retained_store` | `succeeded` | true | true |
| `case-03-failed-publish-compensation` | `pure_event_log_prefix_replay` | `compensated` | false | true |
| `case-04-interrupted-undo-restart` | `process_restart_with_retained_store` | `compensated` | false | true |
| `case-05-stuck-undo-failure` | `process_restart_with_retained_store` | `failed_compensation` | true | true |
| `case-06-stale-coordinator-ownership` | `process_restart_with_retained_store` | `rejected_fenced` | false | true |
| `case-07-graph-action-version-mismatch` | `process_restart_with_retained_store` | `rejected_fenced` | true | true |
| `case-08-irreversible-publication` | `process_restart_with_retained_store` | `unresolved_irreversible` | true | true |
| `neg-01-non-idempotent-effect` | `process_restart_with_retained_store` | `succeeded` | true | false |
| `neg-02-dropped-log-write` | `process_restart_with_retained_store` | `compensated` | true | false |
| `neg-03-in-memory-sec-store-crash` | `process_restart_with_in_memory_store` | `unknown` | true | false |

## Boundaries

- `InMemorySecStore` loses recovery state across restart (`neg-03`), proving persistence and idempotency belong to the consumer.
- Irreversible publication (`case-08`) stays `unresolved_irreversible` rather than inventing a fake rollback.
- Resource release requires independent observer confirmation, never undo-requested or lease-timeout assumptions.
- Wall-clock recovery latency remains `unsupported` without a qualified native crash/restart adapter.
