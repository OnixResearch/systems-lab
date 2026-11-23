# Issue #22: Tokio LIFO Slot & Eager Driver Handoff Comparison

- **Evidence class**: `synthetic_ticks` (external Linux/NixOS Tokio runtime: `unavailable_external_runtime`)
- **Reference**: `oxidecomputer/oxide-tokio-rt` @ `8469d0e7694855af0762d28e2fd15db29d23b8ba` (`MPL-2.0`; wrapper imported: `false`)
- **Modeled workload decision**: `supported` — candidate improved timer/IO progress (accepted 19 vs 18, max overshoot 0 vs 6 ticks, p99 31 vs 31 ticks) with zero dropped work
- **Live physical decision**: `inconclusive` — live Linux/NixOS Tokio multi-thread wall-clock execution is unavailable in this pure contract harness

## Primary Matched Contention Cohort (Seed 1, Observer Off vs On)

| Treatment | Observer | Accepted/Planned | Deadline Failed | Max Timer/IO Overshoot (ticks) | p99 Latency (ticks) | Observer Cost (ticks) |
| --- | --- | --- | --- | --- | --- | --- |
| `tokio_default` | off | 18/19 | 1 | 6 | 31 | 0 |
| `disabled_lifo_only` | off | 18/19 | 1 | 6 | 31 | 0 |
| `eager_handoff_only` | off | 19/19 | 0 | 0 | 31 | 0 |
| `combined_treatment` | off | 19/19 | 0 | 0 | 31 | 0 |
| `tokio_default` | on | 11/19 | 8 | 6 | 69 | 66 |
| `disabled_lifo_only` | on | 11/19 | 8 | 6 | 65 | 66 |
| `eager_handoff_only` | on | 11/19 | 8 | 0 | 69 | 66 |
| `combined_treatment` | on | 11/19 | 8 | 0 | 65 | 66 |

## Repeated-Seed Variance (Seeds 1, 2, 3; Observer Off)

| Treatment | Accepted Range | Max Overshoot Range (ticks) | p99 Latency Range (ticks) |
| --- | --- | --- | --- |
| `tokio_default` | 17..=18 | 6..=8 | 31..=31 |
| `disabled_lifo_only` | 17..=18 | 6..=7 | 31..=31 |
| `eager_handoff_only` | 19..=19 | 0..=0 | 31..=31 |
| `combined_treatment` | 19..=19 | 0..=0 | 31..=31 |

## Blocking Non-Yielding Negative Control

No scheduler setting rescues unbounded non-yielding blocking tasks: `tokio_default`: 1/1 timer/IO deadline failed; `disabled_lifo_only`: 1/1 timer/IO deadline failed; `eager_handoff_only`: 1/1 timer/IO deadline failed; `combined_treatment`: 1/1 timer/IO deadline failed.

## Guardrails & Limitations

- Exceeded deadlines remain in raw rows and distributions as failures, never dropped.
- No-drop-win guard verified: `true` (a faster cell with corrupted/dropped work is rejected).
- Missing `tokio_unstable` marks candidate treatments `unavailable` rather than mutating the baseline.
- No production default change in Aspen, Kiln, or Lattice is mandated by this contract harness.
