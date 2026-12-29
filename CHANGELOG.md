# Changelog

All notable changes to `echo-dag` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-29

Initial public MIT release of `echo-dag`.

### Added

- **4-layer content-addressed Merkle DAG (`echo-dag` / `echo_dag.dag`)**:
  - Strict layer monotonicity (`L0_EXEMPLAR` → `L1_QUARANTINE` → `L2_SYNOPSIS` → `L3_COMPOSITE`) with domain-separated SHA-256 digests (`echo:node:v1`, `echo:fusion:v1`).
  - Kahn's topological sort acyclicity verification on writes and `verify`.
  - Append-only `events.jsonl` ledger paired with atomic `dag.json` snapshot drift detection and private `0600`/`0700` file handling under advisory locks.
- **Orthogonal static quarantine layer (`echo-quarantine` / `echo_dag.quarantine`)**:
  - Unicode NFKC normalization and zero-width/bidi control stripping prior to scanning.
  - Static fail-closed vetting (`PASS` / `HOLD` / `REJECT`) for prompt-injection overrides, credential/secret token shapes (redacted and never logged), remote shell pipes, and access-control bypass attempts.
- **Submodular 4–5× orthogonal skill fusion (`echo-fusion` / `echo_dag.fusion`)**:
  - Greedy marginal-gain subset selection with hard pairwise Jaccard poser rejection (`max_jaccard = 0.45`).
  - Boundary-aware atomic invariant recall (`R_inv = 1.0`), typed morphism seam validation, Red/Blue minimax critique, and capability non-interference sealing (`Cap(Skill) ∩ Cap_Acquire = ∅`).
  - Explicit 12-character Merkle root approval for atomic bundle promotion and multiplicative weights lane calibration.
- **Zero runtime dependencies**: Pure Python 3.10+ standard library implementation (`dependencies = []`) with three console entrypoints (`echo-dag`, `echo-quarantine`, `echo-fusion`).
- **Cross-OS verification**: 32 unit tests passing across Ubuntu (Python 3.10–3.13), macOS (Python 3.12), and Windows (Python 3.12).

[0.1.0]: https://github.com/meltoniallc/echo-dag/releases/tag/v0.1.0
