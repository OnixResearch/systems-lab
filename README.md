# Systems Lab

Comparative experiments for how Onix systems compose: work admission, worker execution, shared model services, resource accounting, recovery, and state sharing.

The first executable is a dependency-free Rust discrete-event simulation of two campaigns sharing one constrained service. It makes queue pressure and campaign ordering inspectable. Its ticks and completions are synthetic; it measures no hardware, model, GPU utilization, wall-clock throughput, or independently checked task quality.

## Run the seed

```sh
nix develop
cargo test --locked
mkdir -p runs
cargo run --locked -- benchmark --out runs/first-baseline
```

The output directory must be new and its parent must exist. The CLI writes `inputs.json`, `results.json`, `summary.md`, and finally `COMPLETE`. An absent marker means the output set is incomplete. The marker means publication completed; it does not mean every simulated task succeeded.

The pinned toolchain is Rust 1.85.1. With that toolchain installed, the Cargo commands also work outside the Nix shell. The seed passed 11 tests, formatting, Clippy and byte-identical repeated runs. GitHub CI also passed the pinned Nix checks, build and benchmark on its Linux runner; [retained evidence](evidence/bootstrap/README.md) records the exact scope and result.

## What is implemented

| Area | Current scope |
| --- | --- |
| Workload | `shared-serving-v1`: 12 authored tasks, two campaigns, all arriving at tick 0, each needing 3 service ticks |
| Capacity | Four worker slots, one running service slot, one queued service request |
| Comparison | `fixed-fifo`, `capacity-fifo`, `capacity-round-robin` |
| Bounds | Retry delay 1 tick, at most 64 attempts per task, horizon 64 ticks |
| Results | Complete task population, attempts/rejections, logical waiting and completion times, per-campaign outcomes, capacity peaks |
| Reproducibility | Deterministic authored inputs and bounded local execution; fresh output directories |
| Integration | No product adapters or live service calls yet |

The policies are small reference models. `capacity-round-robin` alternates eligible campaigns under exact simulated capacity; it is not an implementation or qualification of Kiln's production fairness policy. No policy can improve this fixture's fixed service capacity. The experiment asks which outcomes change when admission and ordering change under the same workload.

## Research questions

- When do more workers only increase rejected requests or waiting rather than completed useful work?
- Can capacity-aware admission and campaign fairness improve waiting distribution while preserving accepted outcomes and budgets?
- How do stale observations, reservation races, cancellation, retries, and recovery affect end-to-end completion?
- Which state-sharing or retention costs become material across real product consumers?

These questions become physical performance claims only after a controlled adapter, independently checked task outcomes, complete failure accounting, and repeated measured runs exist.

## Ownership

| Owner | Responsibility retained there |
| --- | --- |
| [Kiln](https://github.com/OnixResearch/kiln) | Work/attempt admission, campaign semantics, global tenant ordering, budgets and acceptance |
| [Lattice](https://github.com/OnixResearch/lattice) | Workflow execution and exact worker, execution and model-service bindings |
| [Aspen / Molten](https://github.com/brittonr/aspen/tree/molten) | Resource offers, authoritative allocation/reservations, runtime and storage operations |
| [Inference Lab](https://github.com/OnixResearch/inference-lab) | Backend, serving, readiness and model-lifecycle measurement protocols |
| Campaign | Reusable search, selection and exploration policies |
| [ChaosControl](https://github.com/brittonr/chaoscontrol) | Supported fault execution, recording and replay |
| Systems Lab | Matched composition experiments, adapters, measurement joins and scoped comparative reports |

A result can motivate an issue in an owner repository. It cannot grant dispatch authority, allocate production resources, change policy, certify a release, or transfer ownership.

## Read next

- [Architecture and boundaries](docs/architecture.md)
- [Experiment protocol and metric meanings](docs/experiment-protocol.md)
- [Pinned source review](docs/source-review.md)
- [Research roadmap](docs/roadmap.md)
- [Executed bootstrap results and validation evidence](evidence/bootstrap/README.md)
- [Contribution instructions](AGENTS.md)
- [Seed OpenSpec change](openspec/changes/seed-shared-serving-benchmark/proposal.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
