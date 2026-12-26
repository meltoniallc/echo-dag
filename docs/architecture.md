# Echo DAG Architecture — Merkle DAG, Capability Isolation & 4–5x Modality Fusion

This document specifies the deterministic mathematical and security contracts implemented by `echo_dag.dag` (`echo-dag`), `echo_dag.quarantine` (`echo-quarantine`), and `echo_dag.fusion` (`echo-fusion`).

## 1. Content-Addressed Merkle DAG

Every artifact across the lifecycle is stored as an immutable node in a layered Directed Acyclic Graph $\mathcal{G} = (V, E, H)$ persisted outside Git under `~/.local/state/echo-dag/` (override with `--state-dir` or `ECHO_DAG_STATE_DIR`).

### Layers & Acyclicity Invariant

| Layer Constant | Rank | Meaning | Allowed Parent Layers |
| --- | ---: | --- | --- |
| `L0_EXEMPLAR` | 0 | Raw ingested source from a registered discovery lane | none (`[]`) |
| `L1_QUARANTINE` | 1 | Orthogonal static vetting receipt (`Q ∈ {0, 1}`) | `L0_EXEMPLAR` |
| `L2_SYNOPSIS` | 2 | Lossless-mechanics distilled methodology (`R_inv = 1.0`) | `L1_QUARANTINE` (with `Q = 1`) |
| `L3_COMPOSITE` | 3 | Sealed 4–5x fused `<prefix>-<modality>` skill root | 4–5 `L2_SYNOPSIS` nodes (+ optional prior `L3_COMPOSITE` with lower `pass_index`) |

On every ledger write and verification run, `EchoLedger.verify_acyclic()` validates strict layer monotonicity and executes Kahn's topological sort. Circular self-distillation (feeding a distilled summary back as an independent L0 source) is structurally impossible.

### Canonicalization & Domain-Separated SHA-256

- **Text canonicalization (`canonical_text`):** Unicode NFKC normalization, zero-width and bidi control stripping, `\r\n` / `\r` → `\n`, trailing spaces per line stripped, single trailing newline normalized.
- **JSON canonicalization (`canonical_json`):** UTF-8 encoded `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
- **Node digest (`hash_node`):**
  ```text
  SHA-256("echo:node:v1\0" || layer || "\0" || canonical_json(payload) || "\0" || ",".join(sorted(parents)) || "\0" || supersedes_root)
  ```
- **Composite root (`hash_composite_root`):**
  ```text
  SHA-256("echo:fusion:v1\0" || modality || "\0" || pass_index || "\0" || canonical_json(choreography) || "\0" || canonical_json(stress_test) || "\0" || ",".join(sorted(l2_hashes)) || "\0" || canonical_json(bundle_file_hashes))
  ```

SHA-256 Merkle hashing guarantees **content-addressing, lineage auditability, and tamper/drift detection** between the append-only `events.jsonl` log and `dag.json` snapshot. Prompt-injection and credential-leak defenses live orthogonally in `echo_dag.quarantine`; cryptographic binding guarantees a vetted node cannot silently mutate after inspection.

### Filesystem Safety Invariants

- **Outside Git:** Runtime state directories and staged composite bundles fail closed (`STATE_INSIDE_GIT`) if placed inside any Git repository tree.
- **No Symlinks, Junctions, or Hardlinks:** `safe_path()` and `_walk_bundle_files_no_symlinks()` reject symlinked ancestors, reparse junctions, and multi-hardlink regular files before reads or writes; state writes use `O_NOFOLLOW`, advisory file locks (`fcntl.flock` on POSIX), and private `0600`/`0700` modes.
- **Fail-Closed Non-POSIX WSL UNC Guard:** Non-POSIX hosts refuse writes targeting WSL UNC paths so POSIX permission bits and canonical Linux bundle paths cannot silently degrade.

## 2. Strict Controller-Only Acquisition Boundary (Non-Interference)

$$\text{Cap}(\text{Skill}) \cap \text{Cap}_{\text{Acquire}} = \emptyset$$

- Only the **controller process** invokes `echo-dag ingest`, `echo-quarantine`, or external discovery lanes.
- `echo-fusion seal` scans every file inside a staged composite skill bundle (including the generated `references/provenance.json` before committing the `L3_COMPOSITE` node) and **fails closed** if any synthesized skill instructs an agent to run skill installers (`npx skills`, `clawhub`, plugin installers), invoke `echo-dag` / `echo-quarantine` / `echo-fusion`, clone external skill repos, or mutate local skill directories.

## 3. Submodular 4–5x Modality Selection

Given modality basis capabilities $U_T$ with weights $w_u > 0$, candidate L2 coverage vectors $c(s, u) \in [0, 1]$, and candidate word-trigram + invariant shingle sets $K(s)$:

$$F(S) = \sum_{u \in U_T} w_u \left(1 - \prod_{s \in S}(1 - c_{\text{eff}}(s, u))\right) - \lambda \sum_{\substack{s_a, s_b \in S \\ a < b}} J(s_a, s_b)$$

- Pairwise Jaccard similarity $J(s_a, s_b) = |K(s_a) \cap K(s_b)| / |K(s_a) \cup K(s_b)|$ is bounded by `max_jaccard` (default `0.45`) to reject near-duplicate clones ("poser" check).
- Greedy marginal-gain selection picks $m \in \{4, 5\}$ orthogonal methods maximizing $F(S \cup \{s\}) - F(S)$, with deterministic hash-lexicographic tie-breaking.

## 4. Lossless-Mechanics Fidelity & Typed Morphism Composition

- **Atomic Invariant Recall:** Each L2 registration compares the synopsis text against the declared atomic invariants $I(v_i)$ from the exemplar using word-boundary-aware matching. `R_inv = matched / total` must equal `1.0` (fail closed otherwise).
- **Typed Morphism Seam Check:** Each stage $j$ in `choreography.stages` must match its sealed L2 morphism contract (`input_type`, `output_type`, `failure_codomain`) verbatim. For every adjacent pair $(j, j+1)$, `seal` verifies `stages[j].output_type ⊆ stages[j+1].input_type`.
- **Red/Blue Minimax Critique:** `stress_test.attacks` must contain at least one concrete adversarial caricature failure per constituent methodology, each paired with a non-empty `mitigation`.
- **Bundle Hygiene:** `SKILL.md` is bounded to 250 lines with validated YAML frontmatter (`name` matching `<prefix>-<modality>`, `description` ≤ 60 chars including folded multiline YAML scalars) and verified intra-bundle relative Markdown links.

## 5. Multi-Pass Upgrade & Multiplicative-Weights Calibration

- Subsequent passes supersede an existing L3 modality root only when $\Delta F^{(t)}(T) = F(S^{(t)}) - F(S^{(t-1)}) > \epsilon$ (default `0.02`), re-evaluating the prior pass under the current `basis_weights` and `lane_weights` before recording `supersedes_root` and updating `REVIEW-QUEUE.md`.
- Promotion (`echo-fusion promote --modality <m> --approve <12+ hex prefix>`) requires an explicit Merkle root prefix matching the active (non-superseded) L3 pass, re-verifies every bundle file hash and canonical `provenance.json`, copies atomically into the target skill directory while preserving executable mode bits, and appends a `0600` receipt to `promotions.jsonl`.
- `echo-fusion calibrate --lane <lane_id> --reward <r>` updates lane weights in `~/.local/state/echo-dag/lane-weights.json` via $w_\ell^{(t+1)} \propto w_\ell^{(t)} \exp(\eta r)$ ($\eta = 0.25$, $r \in [-1, 1]$).

## 6. Security Posture for Untrusted External Ingestion

When ingesting exemplars from external web or community lanes:

1. Isolate browser or HTTP capture sessions in a dedicated read-only research profile with zero access to personal accounts, wallets, banking, email, or production admin sessions.
2. Restrict automated read-only capture to explicit origin allowlists and immutable source pins (`revision_pin` commit SHAs or content hashes).
3. Respect access controls, authentication boundaries, and challenge gates; capture only already-accessible read-only text into `L0_EXEMPLAR` nodes and screen every node through `echo-quarantine` before distillation.
