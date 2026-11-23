# Issue #3: Independently Accepted Whole-Task Throughput & Total Cost Report

- **Evidence class**: `bounded_contract_harness` (no physical `tasks/second` reported)
- **Independent checker**: decoupled from backend self-reported success

| Arm | Accepted/Planned | Backend claimed ok | Failed | Unverified | Rejected/TO/Cancel/Unres | Dup acks ignored | Unknown cost fields |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `baseline-fixed` | 1/7 | 5 | 2 | 1 | 1/1/1/0 | 1 | 1 |
| `candidate-capacity-aware` | 3/7 | 6 | 1 | 1 | 0/1/0/1 | 1 | 1 |
| `zero-accepted-control` | 0/1 | 1 | 1 | 0 | 0/0/0/0 | 0 | 1 |

## Agent trace replay & complete-job controls

| Job | Trace class | Outcome | Accepted jobs | Service reqs | Tokens | Prefix reused |
| --- | --- | --- | --- | --- | --- | --- |
| `job-accepted-3req` | `independent_task_checking` | `accepted_job` | 1 | 3 | 600 | 260 |
| `job-open-loop-replay-only` | `open_loop_scripted_replay` | `replay_workload_only_unchecked` | 0 | 1 | 140 | 0 |
| `job-diverged-branch-control` | `closed_loop_execution` | `incompatible_branch_divergence` | 0 | 1 | 100 | 0 |
| `job-missing-branch-control` | `independent_task_checking` | `missing_branch` | 0 | 1 | 100 | 0 |
| `job-dropped-and-dup-control` | `independent_task_checking` | `dropped_request` | 0 | 1 | 100 | 0 |
| `job-premature-completion-control` | `independent_task_checking` | `premature_completion_rejected` | 0 | 1 | 60 | 0 |
| `job-wrong-answer-control` | `independent_task_checking` | `wrong_answer_rejected` | 0 | 1 | 60 | 0 |
| `job-checker-failure-control` | `independent_task_checking` | `checker_failure_unverified` | 0 | 1 | 60 | 0 |
