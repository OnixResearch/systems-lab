# Systems Lab Batch 4 (`#22`–`#28`) Bounded Contract Evidence

All artifacts in this directory were generated deterministically in pure dependency-free Rust (`unsafe_code = "forbid"`).

- **Local execution class**: `bounded_contract_harness` / `synthetic_ticks` / `replayed_observations`
- **External live runtimes**: `unavailable_external_runtime` (live Linux/NixOS Tokio multi-thread runtime, live Steno crate & OS process crashes, live isolated `alexzhang13/rlm` & model service, named Apple silicon host + Hoy VMM + licensed macOS guest image + Metal `llama.cpp`, live `renews` / `iroh-news` QUIC/gossip binaries & SQLite files, and live local Rivet engine + Node worker processes are not attached in this workspace and stay strictly separate from contract evidence)
- **Wall-clock throughput & physical latency**: `unsupported` (logical ticks and synthetic storage models never convert to `tasks/second`, milliseconds, physical SQLite sizes, GPU tok/s, power-loss durability, or production promotion)
- **Authority**: A valid evidence bundle grants no execution, reservation, deletion, promotion, or release authority.

## Retained artifacts

| Issue | JSON artifact | Markdown summary | Scope |
| --- | --- | --- | --- |
| `#22` | `issue22-tokio-scheduling.json` | `issue22-tokio-scheduling.md` | Four-cell Tokio LIFO & eager driver-handoff comparison (`oxide-tokio-rt` `8469d0e7` reference), unavailable-treatment preservation, independent oracle & no-drop-win guard, blocking negative control, observer-off/on (`#19`), repeated seeds |
| `#23` | `issue23-saga-recovery.json` | `issue23-saga-recovery.md` | Finite `allocate -> attach -> publish` scratch fixture comparing explicit state machine vs pinned Steno (`9c9f511d`), independent resource observer, separated log-prefix replay vs retained-store restart, fencing, version mismatch, irreversible publication, 3 negative controls |
| `#24` | `issue24-rlm-offloading.json` | `issue24-rlm-offloading.md` | Matched-budget RLM context offloading & programmatic subcalls vs appended context & single-child forward control over frozen short/medium/long corpus, immutable checker, subcall DAG & missing-usage `Unknown`, 7 adversarial controls, `UnsupportedCohort` live gate |
| `#25` | `issue25-macos-vmm-parity.json` | `issue25-macos-vmm-parity.md` | Default-off Hoy vs Apple `Virtualization.framework` protocol & capability-gate validator (`ProtocolDocumentOnlyUnavailableHost` on Linux), author-claim non-target guard, default-off guest-GPU probe refusing silent CPU fallback, failure-retaining dry-run reducer |
| `#26` | `issue26-slime-nntp-catchup.json` | `issue26-slime-nntp-catchup.md` | Isolated `bots.general`/`bots.announce` NNTP catch-up (`GROUP`->`OVER`->`ARTICLE`) vs live watch (`brittonr/renews` `0b147817`/`2c56f361`), `References` threading fidelity, planted-instruction probes (follow = hard failure), `fabric-lab#8` boundary, `iroh-gossip` `0.101` vs `0.103.0` companion |
| `#27` | `issue27-renews-sqlite-gc.json` | `issue27-renews-sqlite-gc.md` | Local-fixture-only chatty-bot `renews` (`0b147817`) SQLite growth, leftover `overview` rows, expired message-ID re-injection (`CHECK`/`IHAVE`/`POST`) pre-fix vs post-fix (`renews#2`), production-target guard, local `OVER + ARTICLE` vs gossip notify + pull |
| `#28` | `issue28-rivet-worker-loss.json` | `issue28-rivet-worker-loss.md` | Default-off local 1-engine 2-worker worker-loss recovery on pinned `@rivet-dev/pi` `0.5.6`, `rivetkit` `3.1.1`, `Pi Durable` `1.5.2`: no-heartbeat (`none` & `crash_policy: "restart"`) vs scheduled heartbeat, atomic vs split-commit negative control, missing-engine `Unsupported` gate |
