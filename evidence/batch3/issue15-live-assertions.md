# Issue #15: Live Assertions vs Explicit Registry Subscriptions

- **Evidence class**: `bounded_contract_harness` (external Syndicate transport: `unavailable_external_runtime`)
- **Pinned reference**: Syndicate/rs `9fc4d5433cc7d68aadbc07a7dffefdb0a0c8f52a` (static `RelayEntity::sync` gap recorded as `unsupported_static_inspected_gap`)
- **Topology**: 2 producers (`producer-a`, `producer-b`), bounded observers (`observer-1`, `observer-2`), 1 coordination service (`exp-coord-svc-v1`)

| Arm | Conserved | Chronological | First/Final | Reconnect | Stale Window | Orphaned Facts/Interests | Cleanup Delay |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `explicit_registry_subscription` | true | true | true/true | true | 9 | 0/0 | 9 |
| `syndicate_live_assertions_model` | true | true | true/true | true | 4 | 0/0 | 5 |

## Negative controls (authority fencing)

All 4 stale/identity-weak authority controls were rejected. Observation disappearance never establishes physical termination or capacity release.
