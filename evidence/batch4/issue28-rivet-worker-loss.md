# Issue #28: Default-Off Worker-Loss Recovery on Pinned Rivet & Pi Durable

- **Evidence class**: `bounded_contract_harness` (live local Rivet engine & workers: `unavailable_external_runtime`)
- **Live prerequisite gate**: `unsupported` (confirms article: `false`) — treated as unsupported (never pass or article confirmation): local Rivet engine unavailable; pinned @rivet-dev/pi@0.5.6 / rivetkit@3.1.1 / Pi Durable@1.5.2 unavailable; author spike source unpublished (reconstructed-spike gap)
- **Pinned stack**: `@rivet-dev/pi` `0.5.6` (`88392beec41fafe0673b3f797bae92a2c1313754`), `rivetkit` `3.1.1` (`319e4d2940089bc6db42d2f99c6d83dcd33aaa3a`), `Pi Durable` `1.5.2` (`b4afdddf44e059c67ccf5097e5317d913521b470`)
- **Topology**: 1 local engine, 2 workers (`worker-a`, `worker-b`), scripted non-network model, default-off

## Contract-Harness Recovery Arms (Forced Kill of `worker-a` at Tick 2 of 6)

| Arm | Crash Policy | Heartbeat | Atomic Commit | Killed-Worker Behavior | Missing / Repeated Ticks | Exact |
| --- | --- | --- | --- | --- | --- | --- |
| `no_heartbeat_crash_policy_none` | `none` | false | true | `stayed_at_last_committed_tick_until_explicit_call` | 0 / 0 | true |
| `no_heartbeat_crash_policy_restart` | `restart` | false | true | `stayed_at_last_committed_tick_until_explicit_call` | 0 / 0 | true |
| `scheduled_heartbeat_crash_policy_restart` | `restart` | true | true | `resumed_via_durable_heartbeat_on_surviving_worker` | 0 / 0 | true |
| `negative_control_split_non_atomic_commit` | `restart` | true | false | `tick_anomaly_detected` | 0 / 2 | false |

## Boundaries & Non-Goals

- Missing engine, package, or unpublished spike source stays `unsupported`, never a pass or confirmation of unverified blog claims.
- Does NOT add Rivet or Pi Durable to Molten, Lattice, or Animus, and does NOT widen `systems-lab#11`.
- Cross-host fencing stays with `brittonr/aspen#20`; checkpoint hooks stay with `OnixResearch/lattice#12`.
- Not evidence of power-loss durability, network partitions, Rivet Cloud, streaming, sandboxes, auth, cron, or general exactly-once guarantees.
