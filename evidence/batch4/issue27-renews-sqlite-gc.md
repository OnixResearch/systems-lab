# Issue #27: Local Chatty-Bot `renews` SQLite Growth, Leftover Overview & Expired-ID Re-Injection

- **Evidence class**: `bounded_contract_harness` (live local `renews` SQLite process: `unavailable_external_runtime`)
- **Pinned `brittonr/renews`**: `0b1478173d7732d8dbf17944bd23f5c1bfe1ecae` (companion GC fix: `brittonr/renews#2`; cross-link: `systems-lab#26` unchanged)
- **Local target guard**: endpoint `local-fixture://127.0.0.1:11999` (`local-chatty-bot-fixture.sqlite`); `slime.onix.computer` / production DB rejected: `true`

## Before-Fix vs After-Fix Retention Comparison (`N = 60` Posts + 2 Purge Cycles + 1 Cancel)

| Mode | Final Messages | Final Overview | Leftover Overview | Leftover Verdict | Re-Injection Stored (CHECK/IHAVE/POST) |
| --- | --- | --- | --- | --- | --- |
| `pre_fix_baseline_0b147817` | 19 | 60 | 41 | `baseline_observation` | CHECK:true, IHAVE:true, POST:true |
| `post_fix_gc_contract` | 19 | 19 | 0 | `passed` | CHECK:false, IHAVE:false, POST:false |
| `negative_control_broken_post_fix` | 19 | 60 | 41 | `failed_check` | CHECK:true, IHAVE:true, POST:true |

## Local Retrieval Comparison (`20 articles`)

- `OVER + ARTICLE`: 21 round-trips, 42 logical ticks
- `Gossip notify + pull`: 20 round-trips, 41 logical ticks
- Physical wall-clock retrieval timing and SQLite file sizes remain `unsupported` without a live local `renews` run.
