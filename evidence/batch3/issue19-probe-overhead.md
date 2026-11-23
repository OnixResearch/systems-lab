# Issue #19: Probe Completeness & Observer Overhead (`bpftime`, Kernel Uprobes, Static USDT / `tokio-dtrace`)

- **Evidence class**: `bounded_contract_harness` (external native probe runtime: `unavailable_external_runtime`)
- **Pinned static probes**: `usdt@a672a47cdbdd4559de38a534105223230b416611` (`Apache-2.0`), `tokio-dtrace@91f72de4510298aec4a3772d4eaef6426ec2f85e` (`arm64` cell qualified: `false`)
- **Tokio-dtrace `terminate`-before-`poll-end` reconciled**: `1` (`false_unmatched_polls = 0`, `incomplete_poll_intervals = 0`)

| Arm | Attach Mode | Observed/Expected | Startup/Attach/Steady/Detach | Status |
| --- | --- | --- | --- | --- |
| `untraced_control` | `none_untraced` | 0/64 | 2/0/20/1 | `complete_reconciled` |
| `application_oracle_baseline` | `in_process_oracle` | 64/64 | 2/1/23/1 | `complete_reconciled` |
| `static_usdt_tokio_dtrace_baseline` | `static_compiled_usdt_registration` | 64/64 | 3/2/22/2 | `complete_reconciled` |
| `kernel_uprobe` | `kernel_perf_uprobe_attach` | 64/64 | 2/5/31/3 | `complete_reconciled` |
| `bpftime_userspace_uprobe_preload` | `userspace_ld_preload` | 64/64 | 4/3/24/2 | `complete_reconciled` |
| `bpftime_userspace_uprobe_runtime_injection` | `userspace_runtime_injection` | 62/64 | 4/7/25/4 | `incomplete_attach_gap` |
