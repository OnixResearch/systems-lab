# Requirement Spec: Local Chatty-Bot renews SQLite Growth, Leftover Overview, and Expired-ID Re-Injection (`#27`)

## Requirement: local-only chatty-bot SQLite retention baseline vs post-fix GC contract
The fixture SHALL run strictly against a local isolated `renews` fixture (refusing `slime.onix.computer` and production slime DB targets), anchored on `brittonr/renews` `0b147817` (`0001_initial.sql`, `sqlite.rs`, `retention.rs`) and default-off unless explicitly enabled. Across a fixed `N`-post chatty-bot sequence and purge/expire/cancel cycles, it SHALL record modeled SQLite growth and per-table row counts (`messages`, `group_articles`, `overview`, `expired_message_id_history`), count leftover `overview` rows lacking a matching `group_articles`/`messages` body (baseline observation pre-fix; failed check post-fix), and test expired message-ID re-injection via `CHECK`, `IHAVE`, and `POST` (baseline observation pre-fix; failed check post-fix).

### Scenario: local retrieval path timing comparison and issue #26 / renews#2 boundaries
The experiment SHALL compare `OVER + ARTICLE` against gossip notify + pull on the same local fixture article sequence in logical ticks (wall-clock `Unsupported` locally), cross-link `systems-lab#26` and `brittonr/renews#2`, and state that it neither modifies `#26`'s acceptance criteria nor implements server GC changes inside Systems Lab.
