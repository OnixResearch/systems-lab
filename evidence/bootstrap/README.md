# Bootstrap validation evidence

Executed on 2026-11-14 with Rust 1.85.1. This directory retains one actual authored shared-serving run, its validation logs, and exact source/build-input and artifact SHA-256 hashes in [manifest.json](manifest.json).

## Checks observed

| Check | Result |
| --- | --- |
| Rust formatting | Passed |
| Clippy, all targets, warnings denied | Passed |
| All-target tests | 11 passed: seven simulation tests, two CLI integration tests, two shell unit tests |
| Documentation tests | Passed; no doctests are defined |
| Two CLI benchmark runs | Both completed; all four emitted artifacts were byte-identical |
| JSON report parsing | Inputs and results parsed successfully |
| Local Nix execution | Not executed: Nix is not installed in the local workspace |
| GitHub Actions Nix checks/build | Passed on the configured `ubuntu-24.04` runner; see the remote qualification below |

The tests reconstruct worker/service/queue occupancy from task intervals, check task/attempt conservation, preserve each unfinished phase at the horizon, and cover retry exhaustion/delay, delayed arrivals, heterogeneous service demand, independent worker/queue limits, invalid inputs, and publication without overwriting earlier results. The empty `COMPLETE` marker was present only after the three report files were written.

## Observed synthetic result

| Policy | Completed/planned | Attempts | Rejections | Completion makespan (logical ticks) |
| --- | --- | --- | --- | --- |
| `fixed-fifo` | 12/12 | 177 | 165 | 36 |
| `capacity-fifo` | 12/12 | 12 | 0 | 36 |
| `capacity-round-robin` | 12/12 | 12 | 0 | 36 |

All arms had zero failed and zero unfinished tasks, with a peak of two occupied worker slots, one in-service request and one queued request. The common fixture allows four worker slots. Perfect modeled capacity prevents rejected dispatches but cannot increase the fixed service capacity.

Round robin redistributes waiting: campaign B's first completion moves from tick 21 to tick 6 and its mean completion latency from 171/6 to 126/6 ticks. Campaign A's mean moves from 63/6 to 108/6 ticks. Aggregate latency and makespan are unchanged. This is task-count admission rotation on equal-duration authored tasks, not a general service-time fairness result.

See [summary.md](summary.md), [inputs.json](inputs.json), and [results.json](results.json) for the retained run. Each of the 36 policy/task rows remains represented.

## Interpretation and provenance

The runner executed a deterministic, model-free simulation. No Kiln, Lattice, Molten, model server, GPU, independent task-output checker or fault runner executed. Logical ticks are not seconds; a simulated completion means its authored service duration elapsed. These records establish seed behavior and local repeatability, without a physical-performance, accepted-useful-work or system-replay claim.

Evidence was generated before the seed commit. The raw report truthfully leaves source revision unrecorded. The bootstrap manifest binds the exact source, tests, toolchain, Nix/CI inputs, artifacts and logs by SHA-256; it is a local validation record, not the external evidence contract proposed in [issue #7](https://github.com/OnixResearch/systems-lab/issues/7).

## Remote qualification

[GitHub Actions run 43561848446](https://github.com/OnixResearch/systems-lab/actions/runs/43561848446) completed successfully for seed commit `6716dbd6aaa958344412f850288a51400c939f49`. The observed job passed `nix flake check --no-update-lock-file`, `nix build --no-update-lock-file`, the CLI benchmark and artifact retention. The package checks execute the tests, formatting, Clippy and doctest command under the pinned Nix toolchain.

[ci-receipt.json](ci-receipt.json) retains the observed run/job/step results and artifact metadata. GitHub retained the benchmark artifact with its source revision and input hashes for 14 days; the artifact archive was not downloaded for this bootstrap record. The local run above remains committed independently of that retention period. The configured aarch64 Linux and Darwin outputs require separate qualification.
