# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately through [GitHub Security Advisories](https://github.com/meltoniallc/echo-dag/security/advisories/new).

**Do not open public GitHub issues for suspected security vulnerabilities.**

When submitting a report, please include:

- The affected `echo-dag` version or commit SHA and Python/OS environment.
- Minimal reproduction steps or a proof-of-concept payload.
- Which security invariant is impacted (for example: quarantine bypass, Merkle/ledger integrity tampering, capability non-interference escape, or filesystem path-guard bypass).

We aim to acknowledge new advisories promptly, investigate with a failing regression test, and coordinate a patched release before public disclosure.

## Fail-Closed Security Philosophy

`echo-dag` is designed around deterministic, fail-closed boundaries for ingesting and composing untrusted external agent methodologies:

- **Unicode-hardened static quarantine:** Inputs are NFKC-normalized and stripped of zero-width and bidi control characters before static scanning for prompt-injection overrides, remote shell pipes, access-control bypasses, and credential shapes.
- **No secret logging:** Detected credential or token shapes are never echoed into terminal logs, audit records, or ledger artifacts.
- **Cryptographic ledger integrity:** Every node and composite fusion seal is bound by domain-separated SHA-256 digests (`echo:node:v1`, `echo:fusion:v1`), strict layer monotonicity (`L0` → `L1` → `L2` → `L3`), and `events.jsonl` vs `dag.json` parity checks.
- **Capability non-interference:** Composite bundles fail closed if skill-acquisition tooling, self-modifying installer invocations, or skill-directory mutation primitives appear in bundle content or `provenance.json` (`Cap(Skill) ∩ Cap_Acquire = ∅`).
- **Filesystem fail-closed guards:** State and staging paths refuse Git repositories, symlinks, junctions, and hardlinks, and write private `0600`/`0700` state files under advisory locks.
- **Explicit Merkle approval:** Promoting a sealed bundle requires explicitly confirming its 12-character Merkle root prefix.
