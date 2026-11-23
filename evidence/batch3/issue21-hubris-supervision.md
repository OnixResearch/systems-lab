# Issue #21: Emulator-Backed Hubris Supervision & IPC Qualification Cohort

- **Evidence class**: `bounded_contract_harness` (external emulator runtime: `unavailable_external_runtime`)
- **Pinned fork**: `brittonr/hubris` @ `7d5b2e6274b124fb12a445a648ec6f6e5ab19961` (`MPL-2.0`)
- **Separated qualification stages**: contract-fixture=`passed_contract_fixture`, compile/boot=`unavailable_external_emulator`, emulator-test=`unavailable_external_emulator`, physical-hardware=`unavailable_physical_hardware`
- **Population**: requested `5` = passed `3` + failed/timed-out `1` + skipped-unsupported-peripheral `1` (conserved: `true`)

| Case | Trigger | Gen Before->After | DeadCode | Unaffected Intact | Post-Restart IPC | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `no_fault_control_synchronous_ipc_and_lease` | `none_no_fault` | 0->0 | false | true | `succeeded` | `passed` |
| `authored_server_fault_and_supervisor_restart` | `fault_triggered_restart` | 0->1 | true | true | `succeeded` | `passed` |
| `supervisor_requested_restart_distinct_from_fault` | `supervisor_requested_restart` | 1->2 | true | true | `succeeded` | `passed` |
| `bounded_test_timeout_never_passes` | `fault_triggered_restart` | 2->2 | false | true | `not_executed` | `timed_out_failed` |
| `unsupported_silicon_i2c_pmbus_peripheral_reduced` | `none_no_fault` | 0->0 | false | true | `not_executed` | `skipped_unsupported_peripheral` |
