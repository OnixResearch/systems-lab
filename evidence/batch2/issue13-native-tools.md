# Issue #13: Shell Access vs Qualified Typed Native Tools

- **Local execution class**: `bounded_contract_harness`
- **External dependencies** (`environment-lab#6`, `animus#20`, `compiler-lab#228`): `unavailable_external_runtime`
- **Freeze guards**: silent binary substitution rejected = `true`; unisolated warmup rejected = `true`

## Cohort Summary

| Cohort | Arm | Accepted/Planned | Rejected | Failed | TimedOut | Unverified | Unresolved | Dup acks ignored | Known cost |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `single_worker_fresh` | `shell_surface` | 2/6 | 1 | 0 | 1 | 1 | 1 | 1 | 180 |
| `single_worker_fresh` | `typed_native_tools_surface` | 3/6 | 1 | 0 | 0 | 1 | 1 | 0 | 144 |
| `two_workers_shared_service` | `shell_surface` | 2/6 | 1 | 0 | 1 | 1 | 1 | 1 | 182 |
| `two_workers_shared_service` | `typed_native_tools_surface` | 3/6 | 1 | 0 | 0 | 1 | 1 | 0 | 145 |
| `cold_vs_retained_session` | `typed_native_tools_surface` | 2/2 | 0 | 0 | 0 | 0 | 0 | 0 | 69 |
| `cold_vs_retained_session` | `typed_native_tools_surface` | 1/2 | 0 | 0 | 0 | 0 | 1 | 0 | 62 |
| `cold_vs_retained_session` | `typed_native_tools_surface` | 0/2 | 1 | 1 | 0 | 0 | 0 | 0 | 44 |
