# Issue #24: RLM Context Offloading & Programmatic Subcalls

- **Evidence class**: `replayed_observations` (scripted trace replay, distinct from live model solving)
- **Live external RLM (`alexzhang13/rlm`)**: `unsupported_cohort` (`unavailable_external_runtime`)
- **Root/leaf model parity**: identical (`true`); heterogeneous models deferred to later factor
- **Practical decision threshold**: `>= 25%` long-partition accepted-rate gain within matched aggregate budget

## Partition Scaling Summary (2 Matched Seeds x 2 Tasks = 4 Trials per Cell)

| Harness Arm | Partition | Accepted/Planned | Overflow Failures | Peak Root Tokens | Max Depth / Fanout |
| --- | --- | --- | --- | --- | --- |
| `conventional_appended_context` | `short` | 4/4 | 0 | 15200 | 0 / 0 |
| `conventional_appended_context` | `medium` | 4/4 | 0 | 62000 | 0 / 0 |
| `conventional_appended_context` | `long` | 0/4 | 4 | 206800 | 0 / 0 |
| `context_offloading_only` | `short` | 4/4 | 0 | 8600 | 0 / 0 |
| `context_offloading_only` | `medium` | 4/4 | 0 | 24000 | 0 / 0 |
| `context_offloading_only` | `long` | 2/4 | 2 | 72400 | 0 / 0 |
| `offloading_plus_programmatic_subcalls` | `short` | 4/4 | 0 | 2320 | 1 / 1 |
| `offloading_plus_programmatic_subcalls` | `medium` | 4/4 | 0 | 2960 | 2 / 3 |
| `offloading_plus_programmatic_subcalls` | `long` | 4/4 | 0 | 4560 | 2 / 8 |
| `single_child_forward_control` | `short` | 4/4 | 0 | 15200 | 1 / 1 |
| `single_child_forward_control` | `medium` | 4/4 | 0 | 62000 | 1 / 1 |
| `single_child_forward_control` | `long` | 0/4 | 4 | 206800 | 1 / 1 |

## Adversarial Failure Controls

| Fault | Outcome | Model Usage Status |
| --- | --- | --- |
| `wrong_child_output` | `failed_wrong_child_output` | `measured(161720)` |
| `missing_evidence` | `failed_missing_evidence` | `unknown` |
| `excessive_recursion` | `failed_recursion_budget` | `measured(161720)` |
| `timeout_exceeded` | `timed_out` | `measured(161720)` |
| `cancelled_by_caller` | `cancelled` | `measured(161720)` |
| `stale_child_result` | `failed_stale_result` | `measured(161720)` |
| `attempted_checker_modification` | `rejected_checker_tamper` | `measured(161720)` |

## Boundaries

- Single-child forwarding control succeeds on `short` (4/4) and fails to scale on `long` (0/4).
- Missing usage stays `unknown`, never `0`.
- Scripted trace outcome: `improvement`; live model outcome: `unsupported`.
