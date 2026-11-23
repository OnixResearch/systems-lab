# Issue #11: Molten–Golem Matched-Durability Benchmark

- **Local execution class**: `bounded_contract_harness`
- **Live Molten/Golem deployments**: `unavailable_external_runtime` (zero live ops/sec ranking)
- **Failure model**: Single-host process-restart scope ONLY (does NOT establish power-loss or cross-host durability)

## Adapter Semantic & Comparability Matrix

| Adapter | Persistence | Ack boundary | Prep | Semantic pass | Survived restart | Readback match | Comparable |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `molten-fsync-cold` | `fsync_durable` | `post_durable_commit` | `cold` | true | true | true | true |
| `golem-wal-cold` | `write_ahead_log_durable` | `post_durable_commit` | `cold` | true | true | true | true |
| `molten-fsync-declared-warm` | `fsync_durable` | `post_durable_commit` | `declared_warm` | true | true | true | true |
| `neg-control-in-memory-volatile` | `in_memory_volatile` | `post_durable_commit` | `cold` | false | false | false | false |
| `neg-control-queue-acceptance-ack` | `fsync_durable` | `queue_acceptance_only` | `cold` | false | false | true | false |
| `neg-control-substituted-artifact` | `write_ahead_log_durable` | `post_durable_commit` | `cold` | true | true | true | false |
| `neg-control-hidden-warm-state` | `fsync_durable` | `post_durable_commit` | `cold` | true | true | true | false |
