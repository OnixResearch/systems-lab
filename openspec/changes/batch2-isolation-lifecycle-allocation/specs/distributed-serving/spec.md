# Requirement Spec: Distributed vs Replicated Serving (`#8`)

## Requirement: matched topology comparison and explicit transport proof
Every serving topology comparison SHALL pin model, tokenizer, request corpus, quantization, backends, and hardware/software identities, retain every planned/failed/rejected request in exact denominators, and verify accepted-output parity independently.

### Scenario: RDMA claim without observed transport proof
Given an arm labeled RDMA without observed transport proof, validation SHALL reject the label. Any fallback to TCP SHALL be recorded explicitly as `tcp_fallback_from_rdma`, and ggml RPC SHALL be restricted to isolated trusted networking only.

## Requirement: separate same-model topology from cross-model capacity feasibility
Same-model comparisons (e.g., `Qwen3.8-27B` replicated vs distributed) SHALL stay strictly separate from cross-model capacity feasibility studies (`Qwen3.8-2.4T-A95B`), which SHALL report per-node usable memory in explicit byte units (accounting for OS/runtime headroom, KV/recurrent state, workspace, and full stored expert weights) and distinguish source compatibility, calculated feasibility, executed runs, and measured task utility without claiming arithmetic sums or RDMA NICs form a coherent memory pool.

## Requirement: Spark engine cohorts and topology vs quantization isolation
Mismatched-node-count engine profiles (`TP2 Edge-LLM` vs `TP3 Hyperflare`) SHALL report separate feasibility cohorts with total hardware/resource-time and carry upstream unsupported combinations (e.g., Edge-LLM TP with speculative decoding or context reuse, or unverified NixOS qualification) into explicit preflight `Unsupported` outcomes. The two-Spark comparison SHALL isolate `single-spark`, `two-spark-replicas`, `two-spark-layer-split`, and `two-spark-tp2` at fixed weights/quantization, and run the 4-bit attention quantization-only change on a single Spark as its own row so quantization gains are never credited to topology.
