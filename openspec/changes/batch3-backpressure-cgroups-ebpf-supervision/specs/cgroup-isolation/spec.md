# Requirement Spec: Session vs Per-Tool Cgroup Isolation (`#17`)

## Requirement: matched aggregate resource budget with parent headroom charged
The comparison SHALL evaluate a session-only cgroup arm against a session-parent plus admitted per-tool child cgroups arm under the exact same aggregate CPU, memory, swap, process, queue, wall-time, and retry bounds, charging reserved parent headroom to the same aggregate budget and reporting CPU and memory comparisons separately.

### Scenario: burst survival, OOM join discipline, enrollment, and hints
An independent parent-state sequence SHALL distinguish `SurvivedIntact`, `Restarted`, `Reconstructed`, and `StateLost` across benign below-limit, child memory burst, child CPU burst, nested shell/background descendants, direct executable/non-shell tool paths, and cancellation/orphaned-child cases. Exit code 137 alone SHALL NOT be classified as OOM without joining kernel/cgroup `memory.events` deltas and signal status. Creation or pre-exec enrollment failure SHALL fail explicitly (never silent passthrough). Agent resource hints SHALL be clamped or rejected within owner-admitted bounds alongside a no-hint control, and optional patched-kernel `memcg_bpf_ops`/`sched_ext` arms SHALL remain gated `Unsupported`.
