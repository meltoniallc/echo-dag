# echo-dag

**Content-addressed 4-layer Merkle DAG, static prompt-injection quarantine, and submodular skill fusion for AI coding agents — built with pure Python 3.10+ stdlib (zero dependencies).**

`echo-dag` gives teams a deterministic, fail-closed pipeline for turning untrusted external methodologies into verified, composable agent skill bundles without prompt-injection smuggling, near-duplicate bloat, or self-modifying skill drift.

- **Zero runtime dependencies** — pure Python 3.10+ standard library (`hashlib`, `json`, `unicodedata`, `re`, `fcntl`, `pathlib`).
- **4-layer Merkle DAG (`L0` → `L1` → `L2` → `L3`)** — domain-separated SHA-256 digests, Kahn's topological sort acyclicity checks, append-only `events.jsonl` + atomic `dag.json` drift detection.
- **Orthogonal static quarantine** — Unicode NFKC + zero-width/bidi stripping before scanning for prompt-injection overrides, credential/secret shapes (never logged), remote shell pipes, and access-control bypasses.
- **Submodular 4–5× orthogonal fusion** — greedy marginal-gain subset selection with hard pairwise Jaccard poser rejection, boundary-aware atomic invariant recall (`R_inv = 1.0`), typed morphism seam checks, Red/Blue minimax critique, and non-interference sealing (`Cap(Skill) ∩ Cap_Acquire = ∅`).

## Architecture

```mermaid
flowchart LR
    L0["L0_EXEMPLAR<br/>Raw Source + Pin"] --> L1["L1_QUARANTINE<br/>NFKC + Injection/Secret Scan (Q ∈ {0,1})"]
    L1 -- "Q = 1 (PASS)" --> L2["L2_SYNOPSIS<br/>Distilled Method (R_inv = 1.0) + Morphism"]
    L1 -- "Q = 0 (HOLD/REJECT)" --> BLOCK["Blocked (Fail-Closed)"]
    L2 --> SEL["Submodular 4–5× Selector<br/>F(S) - λ·ΣJ(a,b), Jaccard ≤ 0.45"]
    SEL --> L3["L3_COMPOSITE<br/>Typed Seams + Minimax + Non-Interference + Merkle Seal"]
    L3 -- "Explicit 12-char Merkle Root Approval" --> PROMO["Promoted Skill Bundle<br/>Atomic Install + 0600 Audit Log"]
```

For the full formal specification, formulas, and threat model, see [docs/architecture.md](docs/architecture.md).

## Installation

```bash
git clone https://github.com/meltoniallc/echo-dag.git
cd echo-dag
python3 -m pip install -e .
```

Or run directly from the source tree with zero install step:

```bash
PYTHONPATH=src python3 -m echo_dag.dag --help
PYTHONPATH=src python3 -m echo_dag.quarantine --help
PYTHONPATH=src python3 -m echo_dag.fusion --help
```

Three console entrypoints are installed:

| CLI | Module | Purpose |
| --- | --- | --- |
| `echo-dag` | `echo_dag.dag` | Ingest `L0_EXEMPLAR` nodes, inspect layer counts, verify SHA-256 hashes & acyclicity |
| `echo-quarantine` | `echo_dag.quarantine` | Run orthogonal `L1_QUARANTINE` static vetting (`PASS` / `HOLD` / `REJECT`) |
| `echo-fusion` | `echo_dag.fusion` | Register `L2_SYNOPSIS`, run submodular `select`, `seal` `L3_COMPOSITE`, `verify`, `promote`, and `calibrate` |

## Quickstart (CLI)

Runtime state is persisted outside Git (default `~/.local/state/echo-dag/`; override with `ECHO_DAG_STATE_DIR` or `--state-dir`).

```bash
export ECHO_DAG_STATE_DIR=/tmp/echo-dag-demo

# 1. Ingest a raw exemplar into L0_EXEMPLAR
cat <<'EOF' > /tmp/sitemap_method.md
Walk robots.txt and XML sitemaps with a bounded BFS frontier queue
and canonical URL deduplication before downstream extraction.
EOF

cat <<'EOF' > /tmp/sitemap_invariants.json
["robots.txt", "bounded BFS frontier"]
EOF

echo-dag ingest \
  --lane lane-05-registries \
  --modality web-extraction \
  --uri https://github.com/example/crawl/blob/deadbeef/SKILL.md \
  --revision deadbeef12345678 \
  --license MIT \
  --file /tmp/sitemap_method.md \
  --invariants-json /tmp/sitemap_invariants.json

# 2. Screen all pending L0 exemplars through orthogonal L1 quarantine
echo-quarantine --all-pending

# 3. Verify cryptographic integrity, snapshot parity, and DAG acyclicity
echo-dag verify
echo-dag stats
```

Once 4 or 5 orthogonal `L2_SYNOPSIS` nodes are registered for a modality (`echo-fusion register-synopsis`), run greedy submodular selection, seal the composite bundle, verify it, and promote with explicit Merkle root approval:

```bash
# 4. Select 4-5 orthogonal methods maximizing F(S) under the Jaccard ceiling
echo-fusion select --modality web-extraction --spec spec.json

# 5. Validate typed seams, minimax critique, hygiene & non-interference, then Merkle-seal
echo-fusion seal \
  --modality web-extraction \
  --bundle-dir /tmp/staged/echo-web-extraction \
  --choreography choreography.json \
  --stress-test stress-test.json \
  --spec spec.json \
  --synopses "<l2_hash_1>,<l2_hash_2>,<l2_hash_3>,<l2_hash_4>"

# 6. Verify bundle + ledger integrity, then promote using the 12-char Merkle root prefix
echo-fusion verify --bundle /tmp/staged/echo-web-extraction
echo-fusion promote --modality web-extraction --approve <12_char_merkle_prefix> --target-skills-dir /tmp/active-skills

# 7. Update lane weights via multiplicative weights after observed outcomes
echo-fusion calibrate --lane lane-08-security-audits --reward 0.8
```

## Quickstart (Python API)

```python
from pathlib import Path
from echo_dag import EchoLedger, ingest_exemplar, quarantine_node, register_synopsis

ledger = EchoLedger(Path("/tmp/echo-dag-py"))

l0 = ingest_exemplar(
    ledger,
    lane_id="lane-05-registries",
    modality="web-extraction",
    uri="https://github.com/example/crawl/SKILL.md",
    content="Walk robots.txt with bounded BFS frontier and canonical URL dedup.",
    revision_pin="deadbeef12345678",
    license_name="MIT",
    invariants=["robots.txt", "bounded BFS frontier"],
)

l1 = quarantine_node(ledger, l0["hash"])
assert l1["payload"]["verdict"] == "PASS"

l2 = register_synopsis(
    ledger,
    l1_hash=l1["hash"],
    modality="web-extraction",
    title="sitemap-crawler",
    synopsis_text="Walk robots.txt using a bounded BFS frontier.",
    morphism={
        "input_type": "SeedURL",
        "output_type": "URLSet",
        "failure_codomain": "BlockedOrTimeout",
    },
    coverage={"crawl_discovery": 0.95},
)

print(ledger.verify_integrity())
```

## Core Security & Integrity Invariants

| Invariant | Enforcement |
| --- | --- |
| **Strict Acyclicity & Layer Monotonicity** | `L0 → L1 → L2 → L3` parent validation + Kahn's topological sort on every write and `verify`. |
| **Content-Addressed Tamper/Drift Detection** | Domain-separated SHA-256 digests (`echo:node:v1`, `echo:fusion:v1`) + `events.jsonl` vs `dag.json` parity check. |
| **Unicode-Hardened Static Quarantine** | NFKC normalization and zero-width/bidi control stripping before prompt-injection, secret-shape, shell-pipe, and bypass checks. |
| **Lossless Invariant Recall** | Boundary-aware matching enforces `R_inv = 1.0` so critical flags and constraints cannot silently drop during distillation. |
| **Poser Clone Rejection** | Pairwise word-trigram + invariant Jaccard similarity ceiling (`max_jaccard = 0.45`) rejects redundant near-duplicates. |
| **Typed Morphism Seams** | Stage `input_type`, `output_type`, and `failure_codomain` must match sealed `L2` contracts and compose across adjacent stages. |
| **Capability Non-Interference** | `Cap(Skill) ∩ Cap_Acquire = ∅` fails closed on skill installers, controller invocations, or skill-dir mutations anywhere in the bundle or `provenance.json`. |
| **Filesystem Fail-Closed Guards** | Rejects state/bundles inside Git repos, symlinks/junctions/hardlinks (`safe_path`, `O_NOFOLLOW`), and non-POSIX WSL UNC writes; writes private `0600`/`0700` files under advisory locks. |

## Configuration

- `ECHO_DAG_STATE_DIR` — Override ledger state directory (default: `~/.local/state/echo-dag`).
- `ECHO_DAG_LANES_PATH` — Override the bundled 10-lane discovery registry (`src/echo_dag/data/default-lanes.json`) with your own JSON file.
- `--skill-prefix` — Customize the composite skill directory/frontmatter prefix in `echo-fusion seal` and `echo-fusion promote` (default: `echo`, yielding `echo-<modality>`).

## Development & Testing

```bash
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
ruff check src tests
```

## License

MIT License — Copyright (c) 2026 Meltonia LLC. See [LICENSE](LICENSE).
