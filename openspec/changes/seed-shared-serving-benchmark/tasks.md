# Implementation tasks

- [x] Document the bounded charter, owner boundaries and pinned source review.
- [x] Specify the authored fixture, three policies, event ordering and metric populations.
- [x] Implement the pure simulation and invariant/failure tests.
- [x] Implement fresh-directory artifact publication with `COMPLETE` last.
- [x] Add pinned Rust/Nix/CI scaffolding.
- [x] Execute formatting, Clippy, 11 tests and repeated benchmark; retain exact validation evidence.
- [ ] Execute the pinned Nix checks/build and retain remote CI qualification.

Local validation and exact source hashes are retained in [bootstrap evidence](../../../evidence/bootstrap/README.md). Nix is unavailable locally; the remote check remains pending until its actual result is observed. Real serving, owner adapters, checked task throughput, ChaosControl replay and storage measurements are future work, not hidden completion criteria for this synthetic seed.
