# Issue #17: Session vs Per-Tool Cgroups Under Matched Resource Budgets

- **Evidence class**: `bounded_contract_harness` (external Linux cgroup v2 host: `unavailable_external_runtime`)
- **Matched aggregate budget**: CPU `2000m`, RAM `2048 MiB` (parent headroom `512 MiB` + child tool `1536 MiB` charged to aggregate), swap `0 MiB`, pids `64`
- **Optional eBPF arm (`memcg_bpf_ops`/`sched_ext`)**: `unsupported_requires_pinned_patched_memcg_bpf_ops_or_sched_ext_kernel`

| Case | Arm | Dimension | Termination Cause | Parent State | Accepted | Overhead/Latency |
| --- | --- | --- | --- | --- | --- | --- |
| `benign_below_limit_control` | `session_only_cgroup` | `baseline_control` | `normal_exit` | `survived_intact` | true | 1/11 |
| `child_memory_burst_over_limit` | `session_only_cgroup` | `memory_isolation` | `cgroup_oom_confirmed` | `state_lost` | false | 1/19 |
| `child_cpu_burst_contention` | `session_only_cgroup` | `cpu_isolation` | `cpu_throttled_completed` | `survived_intact` | true | 1/14 |
| `nested_shell_and_direct_non_shell_descendants` | `session_only_cgroup` | `descendant_enrollment_coverage` | `normal_exit` | `survived_intact` | true | 1/10 |
| `cancellation_with_orphaned_child_unknown_cleanup` | `session_only_cgroup` | `cancellation_and_cleanup` | `cancelled_with_unknown_orphan_cleanup` | `survived_intact` | false | 1/8 |
| `benign_below_limit_control` | `session_parent_plus_per_tool_child_cgroups` | `baseline_control` | `normal_exit` | `survived_intact` | true | 2/12 |
| `child_memory_burst_over_limit` | `session_parent_plus_per_tool_child_cgroups` | `memory_isolation` | `cgroup_oom_confirmed` | `survived_intact` | false | 2/8 |
| `child_cpu_burst_contention` | `session_parent_plus_per_tool_child_cgroups` | `cpu_isolation` | `cpu_throttled_completed` | `survived_intact` | true | 2/16 |
| `nested_shell_and_direct_non_shell_descendants` | `session_parent_plus_per_tool_child_cgroups` | `descendant_enrollment_coverage` | `normal_exit` | `survived_intact` | true | 2/11 |
| `cancellation_with_orphaned_child_unknown_cleanup` | `session_parent_plus_per_tool_child_cgroups` | `cancellation_and_cleanup` | `cancelled_with_unknown_orphan_cleanup` | `survived_intact` | false | 2/9 |
