# Seed shared-serving comparison

## Why

Several worker campaigns can share one constrained service. Increasing client concurrency can add rejected attempts or redistribute waiting while service capacity stays fixed. A small executable comparison gives Systems Lab a concrete starting point and an honest boundary for future owner integrations.

## Change

Add a dependency-free Rust discrete-event simulation with a frozen two-campaign workload, bounded worker/service/queue capacity, three reference admission/order policies, complete task outcomes and deterministic artifacts. Add pinned Nix/Rust tooling, CI and source-grounded ownership/protocol documentation.

## Scope

Only synthetic logical ticks and authored service completions are implemented. There is no network, GPU, live provider, independent task-output checker, physical throughput result, resource reservation authority, production scheduler or system replay claim. Controlled physical fixtures and owner adapters are follow-on work.
