# Issue #25: Hoy vs Apple Virtualization.framework Parity Protocol

- **Evidence class**: `bounded_contract_harness` (live macOS VMM runtime: `unavailable_external_runtime`)
- **Workspace gate status**: `protocol_document_only_unavailable_host` (stays protocol document without a named Apple silicon host + licensed macOS guest image)
- **Execution default-off**: `true`; **Guest-GPU arm default-off**: `true`; **VMM/image bundled**: `false`
- **Author-claim non-target guard**: rejected `5300 ms` threshold (`true`)

## Optional Guest-GPU Capability Probe Controls

| Control | Outcome | Reason |
| --- | --- | --- |
| `default_off_gpu_arm` | `disabled_default_off` | optional guest-GPU arm is default-off |
| `unavailable_or_experimental_gpu_recorded_as_skip` | `skipped_unsupported_gpu` | unavailable or experimental guest GPU path recorded as skip, never silent CPU fallback |
| `negative_control_silent_cpu_fallback_rejected` | `rejected_silent_cpu_fallback` | silent CPU fallback when Metal/GPU probe fails is forbidden; must record SkippedUnsupportedGpu |
| `negative_control_llama_cpp_version_mismatch_rejected` | `rejected_pinned_asset_mismatch` | host and guest must pin identical non-empty llama.cpp revision and model SHA-256 |

## Contract Dry-Run Failure-Retaining Reducer Check (Synthetic Ticks, NOT Live macOS Timings)

| VMM Arm | Planned | Completed Valid | Install Failures | Start Failures | Other Failures | Population Conserved |
| --- | --- | --- | --- | --- | --- | --- |
| `apple_virtualization_framework` | 3 | 2 | 0 | 1 | 0 | true |
| `hoy_hypervisor_framework` | 3 | 2 | 1 | 0 | 0 | true |

## Limitations & Non-Goals

- Live `boot_to_ssh_ms`, `snapshot_save_pause_ms`, `snapshot_restore_ms`, and `llama.cpp` GPU tok/s are all `unsupported` on this non-Apple-silicon workspace.
- Authors' launch numbers (`hoy.cua.ai/launch`) are unverified external claims and never pass/fail targets.
- Does not replace ChaosControl (`#5`) or Hubris emulator (`#21`), does not test VMM escapes, and is not a production admission path for Kiln or Lattice.
