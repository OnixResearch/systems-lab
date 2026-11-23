# Issue #18: Capability-Scoped CO-RE Observation Bundles (Native vs Wasm)

- **Evidence class**: `bounded_contract_harness` (external kernel BPF runtime: `unavailable_external_runtime`)
- **Shared BPF digest**: `cfbb686b51af0d9ae8e50bae46fd1918c1319ad2567b4017018ab95140a1e7c5`
- **Aspen/Molten execution profile**: `blocked_missing_owner_contract` (`wit/molten-component-runtime/runtime.wit` at `1e9c36edc437fdf4118120776d94f71570190511` declares 0 imports; no BPF authority)

| Controller | Observed/Oracle | Package/Transfer | Load/Collect/Teardown | Outcome |
| --- | --- | --- | --- | --- |
| `native_libbpf_controller` | 32/32 | 8/3 | 4/12/2 | `complete_reconciled` |
| `pinned_wasm_controller` | 32/32 | 10/2 | 6/14/3 | `complete_reconciled` |
