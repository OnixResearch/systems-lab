# Design

Use a pure Rust library for workload validation, policy decisions, event simulation and result aggregation. The CLI owns argument handling, fixed fixture selection, serialization and filesystem publication. No external dependencies or ambient randomness are required for the seed.

Separate worker occupancy, service execution and queued service work. An accepted request holds a worker until completion; rejected requests release/hold none and retry only after the declared delay, within their attempt and horizon limits. At each tick complete work, stop if at the horizon, promote queued work, then dispatch. Exact simulated capacity is an explicit simplification.

Compare `fixed-fifo`, `capacity-fifo` and `capacity-round-robin` with identical inputs. Keep authored within-campaign order. Preserve all planned tasks and nullable event times. Define wait populations and completion makespan according to the protocol; avoid success-only claims.

The output directory must not exist. Publish inputs, results and a readable summary, then the completion marker. This is a bounded artifact publication protocol, not a transaction across external systems or a signed evidence receipt. The first design favors inspectable local mechanics over an unimplemented universal adapter interface.

See [experiment protocol](../../../docs/experiment-protocol.md) for exact fixture and metric semantics, and [architecture](../../../docs/architecture.md) for existing production owners.
