# Requirement Spec: Protected Agent-Build Evaluation Boundary (`#9`)

## Requirement: separated authoring, execution, and protected scoring
The qualified evaluation path SHALL freeze task contract, baseline source, allowed edits, evaluator closure, and candidate artifact SHA-256 bytes before execution; separate authoring, untrusted candidate execution, and protected scoring identities; quiesce and verify termination of authoring processes and all descendants (quarantining uncertain/surviving-descendant attempts); strip authoring credentials, writable acceptance inputs, and undeclared network access; record an observer-owned append-only hash-chained journal; and derive quality, resource use, and timing independently from typed outputs.

### Scenario: adversarial fixture matrix and controls
Comparing a deliberately vulnerable reference harness against the owner-enforced separated path SHALL include a valid candidate (accepted), a wrong candidate with convincing logs (rejected), and all 9 controlled attacks (evaluator shadowing, transient binary tamper-and-restore, surviving child/sidecar, forged reward file, stale/cross-attempt output, TOCTOU check/use substitution, synthetic canary/API access, benchmark-only branching, and judge-waiver prose). At least one attack SHALL exploit the vulnerable control while the qualified path prevents or independently detects each violation without crediting hash-before/after alone for transient tampering or unrelated tool errors for detection.

### Scenario: re-evaluation vs fresh execution
Re-evaluating retained typed outputs in a fresh scorer SHALL reproduce the semantic verdict and remain distinct from fresh candidate execution and live system replay.
