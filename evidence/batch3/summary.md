# Systems Lab Batch 3 (`#15`–`#21`) Bounded Contract Evidence

All artifacts in this directory were generated deterministically in pure dependency-free Rust (`unsafe_code = "forbid"`).

- **Local execution class**: `bounded_contract_harness` / `synthetic_ticks`
- **External live runtimes**: `unavailable_external_runtime` (executed Syndicate/rs transport & broker, live delegated Linux cgroup v2 & patched `memcg_bpf_ops`/`sched_ext` kernels, live `libbpf`/`wasm-bpf`/Iroh runtimes, live native `usdt`/`tokio-dtrace`/kernel-uprobe/`bpftime` targets, live Linux Tokio core-dump capture & Hansei binary, and live `sp-emu`/Hubris/Humility emulator & physical Oxide hardware are not attached in this workspace and stay strictly separate from contract evidence)
- **Wall-clock throughput & physical latency**: `unsupported` (logical ticks never convert to `tasks/second`, nanoseconds, silicon timing, or physical security/isolation proofs)
- **Authority**: A valid evidence bundle grants no execution, reservation, deletion, promotion, or release authority.

## Retained artifacts

| Issue | JSON artifact | Markdown summary | Scope |
| --- | --- | --- | --- |
| `#15` | `issue15-live-assertions.json` | `issue15-live-assertions.md` | Explicit registry subscriptions vs Syndicate (`9fc4d543`) live assertions, snapshot-delta gap freshness, multi-owner first/final visibility, facet teardown, predecessor withdrawal safety, authority fences, static `RelayEntity::sync` gap |
| `#16` | `issue16-causal-backpressure.json` | `issue16-causal-backpressure.md` | Local queue flow control vs source-attributed causal work credits under matched caps, independent `outstanding == issued - settled` ledger, event vs byte units, 6 workload + cyclic-deadlock scenarios, 4 minimal accounting-bug counterexamples |
| `#17` | `issue17-cgroup-isolation.json` | `issue17-cgroup-isolation.md` | Session-only vs per-tool child cgroups under matched aggregate budget charging parent headroom, separate CPU/memory comparisons, parent-state sequence oracle, exit-137 vs `memory.events` OOM join, pre-exec enrollment & hint bounds, optional eBPF arm gated `Unsupported` |
| `#18` | `issue18-ebpf-bundles.json` | `issue18-ebpf-bundles.md` | Capability-scoped CO-RE observation bundles across native `libbpf` vs pinned Wasm controllers over identical BPF bytes, Aspen `1e9c36ed` `BlockedMissingOwnerContract` gap, BTF/helper/map/attach feature matrix, kernel/Wasm/canonical-ABI layout checks, 6 negative controls |
| `#19` | `issue19-probe-overhead.json` | `issue19-probe-overhead.md` | Untraced control, application oracle (measuring own perturbation), pinned static `usdt` (`a672a47c`) + async `tokio-dtrace` (`91f72de4`) baseline (`terminate`-before-`poll-end`, disabled-probe control, x86-64 vs unqualified ARM), kernel uprobes, and `bpftime` userspace uprobes |
| `#20` | `issue20-postmortem-tokio.json` | `issue20-postmortem-tokio.md` | Pinned Hansei (`2f7defed`, MPL-2.0) vs ordinary logs/native stacks over frozen external oracle (`channel_wait`, `timer_wait`, `lock_contention`, `blocked_worker`, `benign_parked_idle_worker`, `mid_poll_torn_state`), exact binary/`.tinfo` binding, 5 refusal negative controls |
| `#21` | `issue21-hubris-supervision.json` | `issue21-hubris-supervision.md` | Pinned `brittonr/hubris` (`7d5b2e62`) / `sp-emu` / Humility cohort with separated compile/boot, emulator-test, and physical-hardware stages, no-fault vs authored faults/restarts, 5 negative controls (stale gen, invalid lease, archive mismatch, incomplete dump, HIF op-budget) |
