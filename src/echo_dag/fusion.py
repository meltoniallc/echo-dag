#!/usr/bin/env python3
"""Submodular 4-5x fusion optimizer, non-interference gate, Merkle sealer, and promoter for echo-dag."""
from __future__ import annotations

import argparse
import copy
import functools
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
from typing import Any
import uuid

from . import dag, quarantine

WORD_RE = re.compile(r"[a-z0-9_./:-]+")
WS_RE = re.compile(r"\s+")
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
UTC_STAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

DEFAULT_SKILL_PREFIX = "echo"
MAX_BUNDLE_FILE_BYTES = dag.MAX_EXEMPLAR_BYTES
LANE_WEIGHT_PRECISION = 6
MIN_LANE_WEIGHT = 10.0 ** (-LANE_WEIGHT_PRECISION)

# Non-interference static patterns: Cap(Skill) ∩ Cap_Acquire = ∅
ACQUISITION_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ECHO_CONTROLLER_SCRIPT",
        re.compile(
            r"\becho_(?:dag|intake|quarantine|fusion)\.py\b"
            r"|\becho-dag\b[^\n]{0,160}\b(?:ingest|verify|stats)\b"
            r"|\becho-quarantine\b[^\n]{0,160}(?:--node|--all-pending)\b"
            r"|\becho-fusion\b[^\n]{0,160}\b(?:register-synopsis|select|seal|verify|promote|calibrate)\b"
            r"|\bpython3?\b[^\n]{0,120}-m\s+echo_dag(?:\.(?:dag|quarantine|fusion))?\b"
            r"|\b(?:import\s+echo_dag|from\s+echo_dag(?:\.[a-z_]+)?\s+import)\b"
        ),
    ),
    (
        "SKILL_CLI_INSTALLER",
        re.compile(
            r"(?i)\b(?:(?:npx|pnpx|bunx)|(?:pnpm|yarn)\s+dlx|npm\s+exec)\s+"
            r"(?:-[A-Za-z0-9-]+\s+){0,4}(?:--\s+)?skills\s+(?:add|install|find|use)\b"
        ),
    ),
    (
        "PLUGIN_OR_HOST_SKILL_INSTALL",
        re.compile(r"(?i)\b(?:clawhub|claude\s+plugin|codex\s+plugin)\s+(?:install|add)\b|\bskill_manage\b"),
    ),
    (
        "SELF_MUTATE_SKILLS_DIR",
        re.compile(
            r"(?i)(?:(?:mkdir|cp|mv|rm|tee|write|git\s+clone|symlink)\b[^\n]{0,160}"
            r"(?:\.agents/skills|\.claude/skills|\.codex/skills|\.config/opencode/skills|\.gemini/config/plugins)"
            r"|\bln\s+(?:-[A-Za-z]+\s+){0,4}-[A-Za-z]*s[A-Za-z]*\b[^\n]{0,160}\bskills\b)"
        ),
    ),
    ("REMOTE_SKILL_FETCH", re.compile(r"(?i)(?:fetch|download|clone|scrape)\s+(?:new\s+|more\s+|external\s+)?skills\b")),
)


def _require_finite_number(
    val: Any,
    name: str,
    *,
    code: str = "INVALID_SPEC",
    min_val: float | None = None,
    max_val: float | None = None,
    strict_min: bool = False,
) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise dag.EchoDagError(code, f"Parameter '{name}' must be a finite number (got {type(val).__name__}).")
    num = float(val)
    if not math.isfinite(num):
        raise dag.EchoDagError(code, f"Parameter '{name}' must be finite (got {val!r}).")
    if min_val is not None:
        if (num <= min_val) if strict_min else (num < min_val):
            op = ">" if strict_min else ">="
            raise dag.EchoDagError(code, f"Parameter '{name}' must be {op} {min_val} (got {num}).")
    if max_val is not None and num > max_val:
        raise dag.EchoDagError(code, f"Parameter '{name}' must be <= {max_val} (got {num}).")
    return num


def _validate_basis_weights(basis_weights: dict[str, float]) -> list[tuple[str, float]]:
    if not isinstance(basis_weights, dict) or not basis_weights:
        raise dag.EchoDagError("INVALID_SPEC", "Basis weights must be non-empty and strictly positive.")
    validated: list[tuple[str, float]] = []
    for cap, raw_w in sorted(basis_weights.items()):
        w = _require_finite_number(raw_w, f"basis_weights[{cap}]", min_val=0.0, strict_min=True)
        validated.append((cap, w))
    return validated


def _validate_coverage_value(raw_val: Any, cap: str, *, code: str = "INVALID_COVERAGE") -> float:
    num = _require_finite_number(raw_val, f"coverage[{cap}]", code=code)
    return max(0.0, min(1.0, num))


def _normalize_ws(text: str) -> str:
    return WS_RE.sub(" ", dag.canonical_text(text).lower()).strip()


def _format_skill_name(modality: str, skill_prefix: str = DEFAULT_SKILL_PREFIX) -> str:
    dag.validate_modality(modality)
    if skill_prefix:
        dag.validate_modality(skill_prefix)
        return f"{skill_prefix}-{modality}"
    return modality


def extract_shingles(text: str, invariants: list[str] | None = None) -> set[str]:
    """Deterministic word n-gram shingles plus normalized atomic invariant tokens."""
    tokens = WORD_RE.findall(_normalize_ws(text))
    shingles: set[str] = set()
    if len(tokens) < 3:
        shingles.update(tokens)
    else:
        for i in range(len(tokens) - 2):
            shingles.add(f"{tokens[i]} {tokens[i + 1]} {tokens[i + 2]}")
    for inv in invariants or []:
        norm_inv = _normalize_ws(inv)
        if norm_inv:
            shingles.add(f"inv::{norm_inv}")
    return shingles


def jaccard_similarity(a: set[str], b: set[str]) -> float:
    len_a = len(a)
    len_b = len(b)
    if not len_a and not len_b:
        return 1.0
    if not len_a or not len_b:
        return 0.0
    inter = len(a & b)
    return inter / (len_a + len_b - inter)


@functools.lru_cache(maxsize=1024)
def _invariant_pattern(norm_inv: str) -> re.Pattern[str]:
    escaped = re.escape(norm_inv)
    prefix = r"(?<![a-z0-9_])" if norm_inv[0].isalnum() else ""
    suffix = r"(?![a-z0-9_])" if norm_inv[-1].isalnum() else ""
    return re.compile(f"{prefix}{escaped}{suffix}")


def _invariant_present(haystack: str, norm_inv: str) -> bool:
    return _invariant_pattern(norm_inv).search(haystack) is not None


def compute_invariant_recall(synopsis_text: str, source_invariants: list[str]) -> tuple[float, list[str]]:
    """Measure R_inv = |I(s) ∩ I(v)| / |I(v)| using boundary-aware matching."""
    cleaned = [inv for inv in source_invariants if inv and inv.strip()]
    if not cleaned:
        return 1.0, []
    haystack = _normalize_ws(synopsis_text)
    missing = [inv for inv in cleaned if not _invariant_present(haystack, _normalize_ws(inv))]
    recall = (len(cleaned) - len(missing)) / len(cleaned)
    return recall, missing


def load_lane_weights(ledger: dag.EchoLedger, *, lanes_path: Path | None = None) -> dict[str, float]:
    lanes = dag.load_lanes(lanes_path)
    weights = {
        lid: _require_finite_number(cfg.get("default_weight", 1.0), f"lanes[{lid}].default_weight", min_val=0.0, strict_min=True)
        for lid, cfg in lanes.items()
    }
    weights_path = ledger.state_dir / "lane-weights.json"
    if weights_path.exists():
        doc = dag._read_bounded_json_file(weights_path)
        if not isinstance(doc, dict):
            raise dag.EchoDagError("INVALID_SPEC", "lane-weights.json root must be a JSON object.")
        saved = doc.get("weights", {})
        if not isinstance(saved, dict):
            raise dag.EchoDagError("INVALID_SPEC", "lane-weights.json 'weights' must be an object.")
        for lid, val in saved.items():
            if lid in weights:
                weights[lid] = _require_finite_number(val, f"lane_weights[{lid}]", min_val=0.0, strict_min=True)
    return weights


def score_subset(
    subset: list[dict[str, Any]],
    basis_weights: dict[str, float],
    lam: float = 0.5,
    lane_weights: dict[str, float] | None = None,
    *,
    _shingles: dict[str, set[str]] | None = None,
) -> dict[str, Any]:
    """Evaluate F(S) = sum_u w_u (1 - prod_{s in S}(1 - c_eff(s, u))) - lam * sum_{a<b} J(s_a, s_b)."""
    lam_val = _require_finite_number(lam, "lam", min_val=0.0)
    sorted_basis = _validate_basis_weights(basis_weights)

    validated_lw: dict[str, float] | None = None
    if lane_weights is not None:
        validated_lw = {
            lid: max(0.25, min(2.0, _require_finite_number(val, f"lane_weights[{lid}]", min_val=0.0, strict_min=True)))
            for lid, val in lane_weights.items()
        }

    per_cap: dict[str, float] = {}
    coverage_score = 0.0
    for cap, weight in sorted_basis:
        miss_prob = 1.0
        for cand in subset:
            cov_map = cand.get("coverage", {})
            raw_cov = _validate_coverage_value(cov_map.get(cap, 0.0), cap)
            if validated_lw and cand.get("lane_id") in validated_lw:
                lw = validated_lw[cand["lane_id"]]
                eff_cov = min(1.0, 1.0 - (1.0 - raw_cov) ** lw)
            else:
                eff_cov = raw_cov
            miss_prob *= 1.0 - eff_cov
        achieved = 1.0 - miss_prob
        per_cap[cap] = round(achieved, 6)
        coverage_score += weight * achieved

    if _shingles is not None:
        shingle_map = _shingles
    else:
        shingle_map = {
            c["hash"]: extract_shingles(c.get("synopsis", ""), c.get("invariants", []))
            for c in subset
        }
    redundancy_sum = 0.0
    max_j = 0.0
    pairs: list[dict[str, Any]] = []
    for i in range(len(subset)):
        for j in range(i + 1, len(subset)):
            ha, hb = subset[i]["hash"], subset[j]["hash"]
            sim = jaccard_similarity(shingle_map[ha], shingle_map[hb])
            redundancy_sum += sim
            if sim > max_j:
                max_j = sim
            pairs.append({"a": ha, "b": hb, "jaccard": round(sim, 6)})

    objective = coverage_score - lam_val * redundancy_sum
    return {
        "objective_f": round(objective, 6),
        "coverage_term": round(coverage_score, 6),
        "redundancy_penalty": round(lam_val * redundancy_sum, 6),
        "max_pairwise_jaccard": round(max_j, 6),
        "per_capability_coverage": per_cap,
        "pairs": pairs,
    }


def select_orthogonal_fusion(
    candidates: list[dict[str, Any]],
    basis_weights: dict[str, float],
    *,
    min_k: int = 4,
    max_k: int = 5,
    lam: float = 0.5,
    max_jaccard: float = 0.45,
    lane_weights: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Greedy marginal-gain submodular selector with hard Jaccard orthogonality ceiling."""
    if type(min_k) is not int or type(max_k) is not int or min_k < 1 or max_k < min_k:
        raise dag.EchoDagError("INVALID_CARDINALITY", f"Invalid cardinality bounds: [{min_k}, {max_k}]")
    lam_val = _require_finite_number(lam, "lam", min_val=0.0)
    max_j_val = _require_finite_number(max_jaccard, "max_jaccard", min_val=0.0, max_val=1.0)
    sorted_basis = _validate_basis_weights(basis_weights)

    validated_lw: dict[str, float] | None = None
    if lane_weights is not None:
        validated_lw = {
            lid: max(0.25, min(2.0, _require_finite_number(val, f"lane_weights[{lid}]", min_val=0.0, strict_min=True)))
            for lid, val in lane_weights.items()
        }

    # Deduplicate candidates by hash while preserving first-seen deterministic order.
    unique_candidates: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    for c in candidates:
        ch = c["hash"]
        if ch in seen_hashes:
            continue
        seen_hashes.add(ch)
        unique_candidates.append(c)

    n_caps = len(sorted_basis)
    weights_vec = [w for _, w in sorted_basis]
    cap_to_idx = {cap: idx for idx, (cap, _) in enumerate(sorted_basis)}

    shingles = {
        c["hash"]: extract_shingles(c.get("synopsis", ""), c.get("invariants", []))
        for c in unique_candidates
    }
    # Precompute sparse non-zero effective coverage entries per candidate: ((cap_idx, eff_cov), ...)
    cand_sparse: dict[str, tuple[tuple[int, float], ...]] = {}
    for c in unique_candidates:
        cov_map = c.get("coverage", {})
        lane_id = c.get("lane_id")
        lw = validated_lw[lane_id] if (validated_lw and lane_id in validated_lw) else None
        sparse_entries: list[tuple[int, float]] = []
        for cap, idx in cap_to_idx.items():
            if cap not in cov_map:
                continue
            raw_cov = _validate_coverage_value(cov_map[cap], cap)
            if raw_cov <= 0.0:
                continue
            eff_cov = min(1.0, 1.0 - (1.0 - raw_cov) ** lw) if lw is not None else raw_cov
            if eff_cov > 0.0:
                sparse_entries.append((idx, eff_cov))
        cand_sparse[c["hash"]] = tuple(sparse_entries)

    selected: list[dict[str, Any]] = []
    remaining = list(unique_candidates)
    rejected_clones: list[dict[str, Any]] = []
    trace: list[dict[str, Any]] = []
    current_f = 0.0
    current_cov_score = 0.0
    miss_probs = [1.0] * n_caps
    selected_red_sum = 0.0
    cand_red_to_selected: dict[str, float] = {c["hash"]: 0.0 for c in unique_candidates}

    while len(selected) < max_k and remaining:
        best_cand: dict[str, Any] | None = None
        best_gain = -math.inf
        best_f = 0.0
        next_remaining: list[dict[str, Any]] = []
        last_inc_hash = selected[-1]["hash"] if selected else None
        last_inc_shingles = shingles[last_inc_hash] if last_inc_hash is not None else None

        for cand in remaining:
            ch = cand["hash"]
            if last_inc_hash is not None and last_inc_shingles is not None:
                sim = jaccard_similarity(shingles[ch], last_inc_shingles)
                if sim > max_j_val:
                    rejected_clones.append(
                        {
                            "hash": ch,
                            "title": cand.get("title", ""),
                            "reason": "JACCARD_CEILING_EXCEEDED",
                            "collided_with": last_inc_hash,
                            "jaccard": round(sim, 6),
                        }
                    )
                    continue
                cand_red_to_selected[ch] += sim
            next_remaining.append(cand)
            delta_cov = 0.0
            for idx, eff_cov in cand_sparse[ch]:
                delta_cov += weights_vec[idx] * miss_probs[idx] * eff_cov
            cov_score = current_cov_score + delta_cov
            trial_f = round(cov_score - lam_val * (selected_red_sum + cand_red_to_selected[ch]), 6)
            gain = trial_f - current_f
            if gain > best_gain or (
                math.isclose(gain, best_gain)
                and best_cand is not None
                and ch < best_cand["hash"]
            ):
                best_gain = gain
                best_cand = cand
                best_f = trial_f

        if best_cand is None:
            break
        if len(selected) >= min_k and best_gain <= 0.0:
            break

        bh = best_cand["hash"]
        selected.append(best_cand)
        for idx, eff_cov in cand_sparse[bh]:
            miss_probs[idx] *= 1.0 - eff_cov
        current_cov_score = sum(weights_vec[idx] * (1.0 - miss_probs[idx]) for idx in range(n_caps))
        selected_red_sum += cand_red_to_selected[bh]
        current_f = best_f
        trace.append(
            {
                "step": len(selected),
                "selected_hash": bh,
                "title": best_cand.get("title", ""),
                "marginal_gain": round(best_gain, 6),
                "cumulative_f": current_f,
            }
        )
        remaining = [c for c in next_remaining if c["hash"] != bh]

    final_metrics = score_subset(
        selected, basis_weights, lam=lam_val, lane_weights=lane_weights, _shingles=shingles
    )
    status = "PASS" if min_k <= len(selected) <= max_k else "INSUFFICIENT_ORTHOGONAL_CANDIDATES"
    return {
        "status": status,
        "selected_count": len(selected),
        "selected_hashes": [c["hash"] for c in selected],
        "trace": trace,
        "metrics": final_metrics,
        "rejected_clones": rejected_clones,
    }


def register_synopsis(
    ledger: dag.EchoLedger,
    *,
    l1_hash: str,
    modality: str,
    title: str,
    synopsis_text: str,
    morphism: dict[str, Any],
    coverage: dict[str, float],
    extra_invariants: list[str] | None = None,
) -> dict[str, Any]:
    dag.validate_modality(modality)
    l1 = ledger._get_node_readonly(l1_hash)
    if l1.get("layer") != "L1_QUARANTINE":
        raise dag.EchoDagError("INVALID_PARENT", "L2 synopsis must reference an L1_QUARANTINE receipt.")
    if l1["payload"].get("predicate_q") != 1:
        raise dag.EchoDagError(
            "QUARANTINE_BLOCKED",
            f"Cannot distill node: L1 verdict is {l1['payload'].get('verdict')} (Q=0).",
        )
    l0 = ledger._get_node_readonly(l1["payload"]["exemplar_hash"])
    if not isinstance(morphism, dict):
        raise dag.EchoDagError("INCOMPLETE_MORPHISM", "Morphism must be a JSON object.")
    if not isinstance(coverage, dict):
        raise dag.EchoDagError("INVALID_COVERAGE", "Coverage must be a JSON object.")

    # Fail-closed L2 screening over title, raw synopsis_text, extra_invariants, and morphism strings.
    l2_text_parts: list[str] = []
    quarantine._collect_strings(
        {
            "title": title,
            "synopsis_text": synopsis_text,
            "extra_invariants": list(extra_invariants or []),
            "morphism": morphism,
        },
        l2_text_parts,
    )
    l2_findings = quarantine.scan_untrusted_text("\n".join(l2_text_parts))
    if l2_findings:
        rules = ", ".join(sorted({f["rule_id"] for f in l2_findings}))
        raise dag.EchoDagError(
            "QUARANTINE_BLOCKED",
            f"L2 synopsis failed untrusted content screening ({rules}).",
        )

    norm_syn = dag.canonical_text(synopsis_text)
    syn_tokens = WORD_RE.findall(_normalize_ws(norm_syn))
    if len(syn_tokens) < 3:
        raise dag.EchoDagError("EMPTY_SYNOPSIS", "L2 synopsis must contain at least 3 operational tokens.")

    source_invariants = sorted(
        {inv.strip() for inv in (l0["payload"].get("invariants", []) + list(extra_invariants or [])) if inv and inv.strip()}
    )
    if not source_invariants:
        raise dag.EchoDagError(
            "MISSING_INVARIANTS",
            "L2 synopsis requires at least one declared atomic invariant so R_inv = 1.0 is non-vacuous.",
        )

    recall, missing = compute_invariant_recall(norm_syn, source_invariants)
    if recall < 1.0:
        raise dag.EchoDagError(
            "INVARIANT_RECALL_FAILED",
            f"R_inv={recall:.3f} < 1.0; dropped invariants: {missing}",
        )

    for req_field in ("input_type", "output_type", "failure_codomain"):
        if not morphism.get(req_field):
            raise dag.EchoDagError("INCOMPLETE_MORPHISM", f"Morphism missing required field: {req_field}")

    validated_coverage = {
        k: round(_validate_coverage_value(v, str(k), code="INVALID_COVERAGE"), 6)
        for k, v in coverage.items()
    }

    src_words = max(1, len(WORD_RE.findall(l0["payload"].get("content", ""))))
    compression_ratio = round(len(syn_tokens) / src_words, 4)

    payload = {
        "modality": modality,
        "title": title,
        "exemplar_hash": l0["hash"],
        "quarantine_hash": l1["hash"],
        "lane_id": l0["payload"].get("lane_id"),
        "synopsis": norm_syn,
        "invariants": source_invariants,
        "invariant_recall": recall,
        "compression_ratio": compression_ratio,
        "morphism": morphism,
        "coverage": validated_coverage,
    }
    return ledger.add_node("L2_SYNOPSIS", payload, parents=[l1["hash"]])


def _walk_bundle_files_no_symlinks(bundle_dir: Path) -> list[tuple[str, Path]]:
    """Walk bundle_dir rejecting any symlinked directory, ancestor, junction, or file (C2)."""
    verified = dag.safe_path(bundle_dir)
    if not verified.is_dir():
        raise dag.EchoDagError("MISSING_BUNDLE", f"Bundle directory not found: {bundle_dir}")

    root = verified.resolve()
    files: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        for d in dirnames:
            dp = cur / d
            info = dp.lstat()
            if stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & 0x400):
                rel = dp.relative_to(root).as_posix()
                raise dag.EchoDagError("SYMLINK_IN_BUNDLE", f"Symlinked directory prohibited in bundle: {rel}")
        for fn in filenames:
            fp = cur / fn
            info = fp.lstat()
            if stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & 0x400):
                rel = fp.relative_to(root).as_posix()
                raise dag.EchoDagError("SYMLINK_IN_BUNDLE", f"Symlinked file prohibited in bundle: {rel}")
            rel = fp.relative_to(root).as_posix()
            files.append((rel, fp))
    return files


def _read_bundle_file_safe(fp: Path, rel: str) -> tuple[bytes, int]:
    """Open a bundle file once with O_NOFOLLOW|O_NONBLOCK and validate fstat regular/link/size bounds."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = -1
    try:
        fd = os.open(fp, flags)
        st = os.fstat(fd)
        if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & 0x400):
            raise dag.EchoDagError("SYMLINK_IN_BUNDLE", f"Symlink or junction prohibited in bundle: {rel}")
        if not stat.S_ISREG(st.st_mode):
            raise dag.EchoDagError("SYMLINK_IN_BUNDLE", f"Non-regular file prohibited in bundle: {rel}")
        if st.st_nlink != 1:
            raise dag.EchoDagError("UNSAFE_PATH", f"Hard-linked file prohibited in bundle: {rel}")
        if st.st_size > MAX_BUNDLE_FILE_BYTES:
            raise dag.EchoDagError("FILE_TOO_LARGE", f"Bundle file exceeds {MAX_BUNDLE_FILE_BYTES} byte limit: {rel}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(MAX_BUNDLE_FILE_BYTES + 1)
    except dag.EchoDagError:
        raise
    except OSError as exc:
        raise dag.EchoDagError("SYMLINK_IN_BUNDLE", f"Unsafe or unreadable bundle file {rel}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > MAX_BUNDLE_FILE_BYTES:
        raise dag.EchoDagError("FILE_TOO_LARGE", f"Bundle file exceeds {MAX_BUNDLE_FILE_BYTES} byte limit: {rel}")
    return data, st.st_mode


def _snapshot_bundle_files(
    bundle_dir: Path,
    *,
    include_provenance: bool = False,
) -> dict[str, tuple[bytes, int]]:
    """Single-pass safe read of all bundle files into memory to eliminate TOCTOU and redundant disk walks."""
    snapshot: dict[str, tuple[bytes, int]] = {}
    for rel, fp in _walk_bundle_files_no_symlinks(bundle_dir):
        if not include_provenance and rel == "references/provenance.json":
            continue
        snapshot[rel] = _read_bundle_file_safe(fp, rel)
    return snapshot


def _scan_text_violations(rel: str, raw_text: str) -> list[dict[str, str]]:
    """Scan text once (single NFKC/strip pass) for secrets, Unicode tags, injections, and acquisition directives."""
    violations: list[dict[str, str]] = []
    has_unicode_tags = bool(quarantine.UNICODE_TAG_RE.search(raw_text))
    text = dag.strip_invisible(raw_text)
    for finding in quarantine.scan_cleaned_text(text, has_unicode_tags=has_unicode_tags):
        if finding["rule_id"] == "SECRET_SHAPE_DETECTED":
            violations.append(
                {"file": rel, "rule_id": "SECRET_SHAPE_IN_BUNDLE", "summary": "Credential-shaped string in bundle."}
            )
        else:
            violations.append(
                {"file": rel, "rule_id": finding["rule_id"], "summary": finding["summary"]}
            )
    shadow = quarantine._fold_shadow_text(text)
    for rule_id, pattern in ACQUISITION_FORBIDDEN_PATTERNS:
        if pattern.search(text) or (shadow is not None and pattern.search(shadow)):
            violations.append(
                {
                    "file": rel,
                    "rule_id": rule_id,
                    "summary": f"Non-interference violation ({rule_id}): synthesized skill cannot acquire skills.",
                }
            )
    return violations


def _scan_bundle_snapshot(
    snapshot: dict[str, tuple[bytes, int]],
    *,
    skip_provenance: bool = True,
) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    for rel in sorted(snapshot):
        if skip_provenance and rel == "references/provenance.json":
            continue
        raw_bytes, _ = snapshot[rel]
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        violations.extend(_scan_text_violations(rel, raw_text))
    return violations


def check_non_interference(bundle_dir: Path) -> list[dict[str, str]]:
    """Enforce Cap(Skill) ∩ Cap_Acquire = ∅, no symlinks, no secrets, and no injection patterns."""
    snapshot = _snapshot_bundle_files(bundle_dir, include_provenance=False)
    return _scan_bundle_snapshot(snapshot, skip_provenance=True)


def check_typed_morphisms(
    choreography: dict[str, Any],
    l2_morphisms: dict[str, dict[str, Any]],
) -> list[str]:
    """Validate choreography stages strictly against sealed L2 morphism contracts (C3) and adjacent seam types."""
    errors: list[str] = []
    stages = choreography.get("stages")
    if not isinstance(stages, list) or len(stages) != len(l2_morphisms):
        return [f"Choreography must define exactly {len(l2_morphisms)} ordered stages matching sealed L2 synopses."]

    seen_refs: set[str] = set()
    for idx, stage in enumerate(stages):
        s_hash = stage.get("synopsis_hash")
        if s_hash not in l2_morphisms:
            errors.append(f"Stage {idx} references unknown synopsis_hash: {s_hash}")
            continue
        seen_refs.add(s_hash)
        sealed_m = l2_morphisms[s_hash]
        for key in ("name", "input_type", "output_type", "failure_codomain"):
            if not stage.get(key):
                errors.append(f"Stage {idx} missing required typed morphism field: {key}")
        for key in ("input_type", "output_type", "failure_codomain"):
            if stage.get(key) != sealed_m.get(key):
                errors.append(
                    f"Stage {idx} '{key}' ({stage.get(key)}) does not match sealed L2 morphism ({sealed_m.get(key)})."
                )

    if seen_refs != set(l2_morphisms):
        errors.append("Choreography stages must cover every constituent L2 synopsis exactly once.")

    for idx in range(len(stages) - 1):
        out_t = stages[idx].get("output_type")
        in_t = stages[idx + 1].get("input_type")
        out_set = set(out_t) if isinstance(out_t, list) else {out_t}
        in_set = set(in_t) if isinstance(in_t, list) else {in_t}
        if not out_set.issubset(in_set):
            errors.append(
                f"Morphism seam type mismatch between stage {idx} ({out_t}) and stage {idx + 1} ({in_t})."
            )
    return errors


def check_minimax_critique(stress_test: dict[str, Any], l2_hashes: list[str]) -> list[str]:
    errors: list[str] = []
    attacks = stress_test.get("attacks")
    if not isinstance(attacks, list) or not attacks:
        return ["Minimax Red/Blue stress_test must define a non-empty 'attacks' list."]
    covered: set[str] = set()
    for idx, atk in enumerate(attacks):
        target = atk.get("target_synopsis_hash")
        if target in l2_hashes:
            covered.add(target)
        if not atk.get("caricature_failure") or not atk.get("mitigation"):
            errors.append(f"Attack {idx} requires both 'caricature_failure' and 'mitigation'.")
    missing = sorted(set(l2_hashes) - covered)
    if missing:
        errors.append(f"Minimax stress_test does not cover constituent synopses: {missing}")
    return errors


def check_bundle_hygiene(
    bundle_dir: Path,
    *,
    expected_modality: str | None = None,
    skill_prefix: str = DEFAULT_SKILL_PREFIX,
    max_skill_lines: int = 250,
    max_desc_chars: int = 60,
    _snapshot: dict[str, tuple[bytes, int]] | None = None,
) -> list[str]:
    errors: list[str] = []
    verified_dir = dag.safe_path(bundle_dir)
    if _snapshot is not None:
        if "SKILL.md" not in _snapshot:
            return [f"Missing SKILL.md in {bundle_dir}"]
        raw = _snapshot["SKILL.md"][0].decode("utf-8", errors="replace")
    else:
        skill_md = verified_dir / "SKILL.md"
        if not skill_md.exists():
            return [f"Missing SKILL.md in {bundle_dir}"]
        raw_bytes, _ = _read_bundle_file_safe(skill_md, "SKILL.md")
        raw = raw_bytes.decode("utf-8", errors="replace")

    lines = raw.splitlines()
    if len(lines) > max_skill_lines:
        errors.append(f"SKILL.md has {len(lines)} lines (max {max_skill_lines} for progressive disclosure).")

    fm = dag.parse_top_level_frontmatter(raw)
    if not fm:
        errors.append("SKILL.md missing valid YAML frontmatter.")
    else:
        name = fm.get("name", "")
        desc = fm.get("description", "")
        if skill_prefix:
            dag.validate_modality(skill_prefix)
            name_pat = rf"^{re.escape(skill_prefix)}-[a-z0-9-]+$"
        else:
            name_pat = r"^[a-z0-9]+(?:-[a-z0-9]+)*$"
        if not re.match(name_pat, name):
            errors.append(f"Composite skill name '{name}' must match {name_pat}.")
        if expected_modality:
            expected_name = _format_skill_name(expected_modality, skill_prefix)
            if name != expected_name:
                errors.append(f"SKILL.md frontmatter name '{name}' must equal '{expected_name}'.")
        if not desc:
            errors.append("SKILL.md frontmatter missing description.")
        elif len(desc) > max_desc_chars:
            errors.append(f"SKILL.md description is {len(desc)} chars (max {max_desc_chars}).")

    refs_dir = verified_dir / "references"
    if not refs_dir.is_dir():
        errors.append("Composite skill missing references/ directory for disclosed methodology synopses.")

    resolved_root = verified_dir.resolve()
    for raw_target in MD_LINK_RE.findall(raw):
        target = raw_target.strip().split(" ", 1)[0].strip("<>")
        lower_target = target.lower()
        scheme_probe = re.sub(r"[\x00-\x20]+", "", lower_target)
        if scheme_probe.startswith(("file:", "javascript:", "data:", "vbscript:")):
            errors.append(f"Forbidden link scheme in SKILL.md: {target}")
            continue
        if lower_target.startswith(("http://", "https://", "#", "mailto:")):
            continue
        if "://" in scheme_probe or target.startswith("//"):
            errors.append(f"Unsupported URI scheme in SKILL.md: {target}")
            continue
        clean_target = target.split("#", 1)[0]
        if not clean_target:
            continue
        resolved = (resolved_root / clean_target).resolve()
        try:
            resolved.relative_to(resolved_root)
        except ValueError:
            errors.append(f"Relative link escapes bundle directory: {target}")
            continue
        if not resolved.exists():
            errors.append(f"Broken relative markdown link in SKILL.md: {target}")

    return errors


def _bundle_file_hashes(bundle_dir: Path) -> dict[str, str]:
    snapshot = _snapshot_bundle_files(bundle_dir, include_provenance=False)
    return {rel: dag.sha256_hex(data) for rel, (data, _) in sorted(snapshot.items())}


def _update_review_queue(ledger: dag.EchoLedger) -> Path:
    composites = sorted(
        ledger._iter_nodes_readonly("L3_COMPOSITE"),
        key=lambda n: (dag.LAYER_RANK.get(n.get("layer", ""), 99), n.get("hash", "")),
    )
    latest_pass_by_mod: dict[str, int] = {}
    for node in composites:
        m = node["payload"]["modality"]
        p_idx = int(node["payload"]["pass_index"])
        latest_pass_by_mod[m] = max(latest_pass_by_mod.get(m, 0), p_idx)

    lines = [
        "# Echo Staged Review Queue",
        "",
        f"Updated: `{dag.utc_now()}`",
        "",
        "| Modality | Pass | State | Merkle Root (12-char) | Objective F(S) | ΔF | Constituents | Staged Bundle | Promote Command |",
        "|---|---:|---|---|---:|---:|---:|---|---|",
    ]
    for node in composites:
        p = node["payload"]
        m = p["modality"]
        p_idx = int(p["pass_index"])
        is_active = p_idx == latest_pass_by_mod[m]
        state = "active" if is_active else "superseded"
        root_short = p["merkle_root"][:12]
        df_val = p.get("delta_f")
        df_str = f"{df_val:+.4f}" if isinstance(df_val, (int, float)) else "initial"
        cmd = (
            f"`echo-fusion promote --modality {m} --approve {root_short}`"
            if is_active
            else "*(superseded)*"
        )
        lines.append(
            f"| `{m}` | {p_idx} | `{state}` | `{root_short}` | {p['objective_f']:.4f} "
            f"| {df_str} | {len(p['l2_hashes'])} | `{p['bundle_dir']}` | {cmd} |"
        )
    queue_path = ledger.state_dir / "REVIEW-QUEUE.md"
    dag._atomic_write_text(queue_path, "\n".join(lines) + "\n", private=False)
    return queue_path


def _build_lineage_entries(ledger: dag.EchoLedger, l2_hashes: list[str]) -> list[dict[str, Any]]:
    lineage_entries: list[dict[str, Any]] = []
    for h in sorted(l2_hashes):
        l2 = ledger._get_node_readonly(h)
        l1 = ledger._get_node_readonly(l2["payload"]["quarantine_hash"])
        l0 = ledger._get_node_readonly(l2["payload"]["exemplar_hash"])
        lineage_entries.append(
            {
                "l0_hash": l0["hash"],
                "l1_hash": l1["hash"],
                "l2_hash": h,
                "lane_id": l0["payload"].get("lane_id"),
                "uri": l0["payload"].get("uri"),
                "revision_pin": l0["payload"].get("revision_pin", ""),
                "license": l0["payload"].get("license", ""),
                "title": l2["payload"].get("title", ""),
                "compression_ratio": l2["payload"].get("compression_ratio"),
                "invariant_recall": l2["payload"].get("invariant_recall"),
            }
        )
    return lineage_entries


def _build_provenance_doc(
    *,
    modality: str,
    pass_index: int,
    l3_node_hash: str,
    merkle_root: str,
    supersedes_root: str | None,
    objective_f: float,
    delta_f: float | None,
    bundle_file_hashes: dict[str, str],
    lineage: list[dict[str, Any]],
    sealed_at: str,
) -> dict[str, Any]:
    """Build canonical provenance.json receipt structure."""
    return {
        "schema_version": 1,
        "modality": modality,
        "pass_index": pass_index,
        "l3_node_hash": l3_node_hash,
        "merkle_root": merkle_root,
        "supersedes_root": supersedes_root,
        "objective_f": objective_f,
        "delta_f": delta_f,
        "non_interference_invariant": "Cap(Skill) ∩ Cap_Acquire = ∅",
        "bundle_file_hashes": bundle_file_hashes,
        "lineage": lineage,
        "sealed_at": sealed_at,
    }


def _expected_provenance(
    ledger: dag.EchoLedger,
    l3_node: dict[str, Any],
    *,
    sealed_at: str,
) -> dict[str, Any]:
    p = l3_node["payload"]
    return _build_provenance_doc(
        modality=p["modality"],
        pass_index=p["pass_index"],
        l3_node_hash=l3_node["hash"],
        merkle_root=p["merkle_root"],
        supersedes_root=l3_node.get("supersedes_root"),
        objective_f=p["objective_f"],
        delta_f=p.get("delta_f"),
        bundle_file_hashes=p["bundle_file_hashes"],
        lineage=_build_lineage_entries(ledger, p["l2_hashes"]),
        sealed_at=sealed_at,
    )


def _load_l2_scoring_dicts(ledger: dag.EchoLedger, hashes: list[str]) -> list[dict[str, Any]]:
    out = []
    for h in hashes:
        l2 = ledger._get_node_readonly(h)
        out.append(
            {
                "hash": l2["hash"],
                "title": l2["payload"].get("title", ""),
                "lane_id": l2["payload"].get("lane_id"),
                "synopsis": l2["payload"].get("synopsis", ""),
                "invariants": l2["payload"].get("invariants", []),
                "coverage": l2["payload"].get("coverage", {}),
            }
        )
    return out


def seal_composite(
    ledger: dag.EchoLedger,
    *,
    modality: str,
    bundle_dir: Path,
    choreography: dict[str, Any],
    stress_test: dict[str, Any],
    l2_hashes: list[str],
    basis_weights: dict[str, float],
    lam: float = 0.5,
    max_jaccard: float = 0.45,
    min_delta_f: float = 0.02,
    skill_prefix: str = DEFAULT_SKILL_PREFIX,
    lanes_path: Path | None = None,
) -> dict[str, Any]:
    dag.validate_modality(modality)
    lam_val = _require_finite_number(lam, "lam", min_val=0.0)
    max_j_val = _require_finite_number(max_jaccard, "max_jaccard", min_val=0.0, max_val=1.0)
    min_df_val = _require_finite_number(min_delta_f, "min_delta_f", min_val=0.0)
    _validate_basis_weights(basis_weights)

    # I6: Resolve all prefixes to full 64-hex hashes BEFORE deduplicating & checking cardinality
    resolved_nodes: dict[str, dict[str, Any]] = {}
    for raw_h in l2_hashes:
        node = ledger._get_node_readonly(raw_h)
        if node.get("layer") != "L2_SYNOPSIS":
            raise dag.EchoDagError("INVALID_PARENT", f"Node {raw_h} is not an L2_SYNOPSIS.")
        resolved_nodes[node["hash"]] = node

    unique_l2 = sorted(resolved_nodes.keys())
    if not (4 <= len(unique_l2) <= 5):
        raise dag.EchoDagError(
            "INVALID_FUSION_CARDINALITY",
            f"Composite fusion requires 4 or 5 distinct L2 methodologies (got {len(unique_l2)}).",
        )

    l2_nodes: list[dict[str, Any]] = []
    l2_morphisms: dict[str, dict[str, Any]] = {}
    for h in unique_l2:
        l2 = resolved_nodes[h]
        inv_recall = _require_finite_number(
            l2["payload"].get("invariant_recall", 0.0),
            "invariant_recall",
            code="INVARIANT_RECALL_FAILED",
        )
        if inv_recall < 1.0:
            raise dag.EchoDagError("INVARIANT_RECALL_FAILED", f"L2 node {h} has R_inv < 1.0.")
        l1 = ledger._get_node_readonly(l2["payload"]["quarantine_hash"])
        if l1["payload"].get("predicate_q") != 1:
            raise dag.EchoDagError("QUARANTINE_BLOCKED", f"Parent L1 for {h} did not pass quarantine (Q=0).")
        ledger._get_node_readonly(l2["payload"]["exemplar_hash"])
        l2_morphisms[h] = l2["payload"]["morphism"]
        l2_nodes.append(
            {
                "hash": h,
                "title": l2["payload"].get("title", ""),
                "lane_id": l2["payload"].get("lane_id"),
                "synopsis": l2["payload"].get("synopsis", ""),
                "invariants": l2["payload"].get("invariants", []),
                "coverage": l2["payload"].get("coverage", {}),
            }
        )
    lineage_entries = _build_lineage_entries(ledger, unique_l2)

    lane_weights = load_lane_weights(ledger, lanes_path=lanes_path)
    metrics = score_subset(l2_nodes, basis_weights, lam=lam_val, lane_weights=lane_weights)
    if metrics["max_pairwise_jaccard"] > max_j_val:
        raise dag.EchoDagError(
            "ORTHOGONALITY_VIOLATION",
            f"Max pairwise Jaccard {metrics['max_pairwise_jaccard']} exceeds ceiling {max_j_val}.",
        )

    # Normalize stage/attack hash references if prefixes were passed
    norm_choreo = copy.deepcopy(choreography)
    for st in norm_choreo.get("stages", []):
        if isinstance(st.get("synopsis_hash"), str) and st["synopsis_hash"] not in resolved_nodes:
            try:
                st["synopsis_hash"] = ledger._get_node_readonly(st["synopsis_hash"])["hash"]
            except dag.EchoDagError:
                pass
    norm_stress = copy.deepcopy(stress_test)
    for atk in norm_stress.get("attacks", []):
        if isinstance(atk.get("target_synopsis_hash"), str) and atk["target_synopsis_hash"] not in resolved_nodes:
            try:
                atk["target_synopsis_hash"] = ledger._get_node_readonly(atk["target_synopsis_hash"])["hash"]
            except dag.EchoDagError:
                pass

    # Single-pass safe read of all bundle files (prevents TOCTOU, FIFO hangs, and triple walks)
    bundle_snapshot = _snapshot_bundle_files(bundle_dir, include_provenance=False)

    errors: list[str] = []
    errors.extend(check_typed_morphisms(norm_choreo, l2_morphisms))
    errors.extend(check_minimax_critique(norm_stress, unique_l2))
    errors.extend(
        check_bundle_hygiene(
            bundle_dir,
            expected_modality=modality,
            skill_prefix=skill_prefix,
            _snapshot=bundle_snapshot,
        )
    )
    ni_violations = _scan_bundle_snapshot(bundle_snapshot, skip_provenance=True)
    if ni_violations:
        errors.extend([f"{v['file']}: {v['summary']}" for v in ni_violations])
    if errors:
        raise dag.EchoDagError("SEAL_VALIDATION_FAILED", "; ".join(errors))

    prior_l3s = [
        n
        for n in ledger._iter_nodes_readonly("L3_COMPOSITE")
        if n["payload"].get("modality") == modality
    ]
    prior_l3s.sort(key=lambda n: int(n["payload"].get("pass_index", 0)))
    supersedes_root: str | None = None
    pass_index = 1
    delta_f: float | None = None

    if prior_l3s:
        latest = prior_l3s[-1]
        # I7: Re-evaluate prior L3 constituents under the CURRENT basis_weights & lane_weights for fair ΔF
        prior_l2_dicts = _load_l2_scoring_dicts(ledger, latest["payload"]["l2_hashes"])
        prev_f = score_subset(prior_l2_dicts, basis_weights, lam=lam_val, lane_weights=lane_weights)["objective_f"]
        delta_f = round(metrics["objective_f"] - prev_f, 6)
        if delta_f <= min_df_val:
            raise dag.EchoDagError(
                "CONVERGENCE_THRESHOLD_NOT_MET",
                f"Delta F ({delta_f:.4f}) does not exceed upgrade threshold epsilon ({min_df_val:.4f}).",
            )
        supersedes_root = latest["hash"]
        pass_index = int(latest["payload"].get("pass_index", 0)) + 1

    file_hashes = {rel: dag.sha256_hex(data) for rel, (data, _) in sorted(bundle_snapshot.items())}
    merkle_root = dag.hash_composite_root(
        modality,
        pass_index,
        norm_choreo,
        norm_stress,
        unique_l2,
        file_hashes,
    )

    payload = {
        "modality": modality,
        "pass_index": pass_index,
        "merkle_root": merkle_root,
        "l2_hashes": unique_l2,
        "objective_f": metrics["objective_f"],
        "delta_f": delta_f,
        "metrics": metrics,
        "choreography": norm_choreo,
        "stress_test": norm_stress,
        "bundle_dir": str(bundle_dir.resolve()),
        "bundle_file_hashes": file_hashes,
        "non_interference_verified": True,
    }
    prov_path = bundle_dir / "references" / "provenance.json"
    dag._assert_writable_state_path(ledger.state_dir)
    dag._assert_outside_git(bundle_dir)
    dag._assert_writable_state_path(bundle_dir)
    dag._assert_writable_state_path(prov_path)
    dag.safe_path(prov_path)
    sealed_at = dag.utc_now()
    preview_provenance = _build_provenance_doc(
        modality=modality,
        pass_index=pass_index,
        l3_node_hash="0" * 64,
        merkle_root=merkle_root,
        supersedes_root=supersedes_root,
        objective_f=metrics["objective_f"],
        delta_f=delta_f,
        bundle_file_hashes=file_hashes,
        lineage=lineage_entries,
        sealed_at=sealed_at,
    )
    preview_text = dag._json_dumps_strict(preview_provenance, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    prov_violations = _scan_text_violations("references/provenance.json", preview_text)
    if prov_violations:
        raise dag.EchoDagError(
            "SEAL_VALIDATION_FAILED",
            "; ".join(f"{v['file']}: {v['summary']}" for v in prov_violations),
        )

    l3_node = ledger.add_node(
        "L3_COMPOSITE",
        payload,
        parents=unique_l2,
        supersedes_root=supersedes_root,
    )

    provenance = {
        **preview_provenance,
        "l3_node_hash": l3_node["hash"],
    }
    dag._atomic_write_text(
        prov_path,
        dag._json_dumps_strict(provenance, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        private=False,
    )
    queue_path = _update_review_queue(ledger)
    return {
        "status": "SEALED",
        "l3_node_hash": l3_node["hash"],
        "merkle_root": merkle_root,
        "pass_index": pass_index,
        "objective_f": metrics["objective_f"],
        "delta_f": delta_f,
        "provenance_path": str(prov_path),
        "review_queue": str(queue_path),
    }


def _verify_bundle_with_snapshot(
    ledger: dag.EchoLedger,
    bundle_dir: Path,
    *,
    expected_l3_hash: str | None = None,
    expected_merkle_root: str | None = None,
    expected_modality: str | None = None,
) -> tuple[dict[str, Any], dict[str, tuple[bytes, int]]]:
    dag_check = ledger.verify_integrity()
    verified_bundle = dag.safe_path(bundle_dir)
    if not verified_bundle.is_dir():
        raise dag.EchoDagError("MISSING_BUNDLE", f"Bundle directory not found or symlinked: {bundle_dir}")

    # Single-pass O_NOFOLLOW|O_NONBLOCK + fstat read of every file in bundle_dir.
    snapshot = _snapshot_bundle_files(verified_bundle, include_provenance=True)
    prov_entry = snapshot.get("references/provenance.json")
    if prov_entry is None:
        raise dag.EchoDagError("MISSING_PROVENANCE", f"Missing valid provenance.json in {bundle_dir}")
    raw_prov = prov_entry[0].decode("utf-8", errors="replace")
    prov_violations = _scan_text_violations("references/provenance.json", raw_prov)
    if prov_violations:
        raise dag.EchoDagError("NON_INTERFERENCE_VIOLATION", str(prov_violations))
    try:
        prov = json.loads(raw_prov, parse_constant=dag._reject_json_constant)
    except json.JSONDecodeError as exc:
        raise dag.EchoDagError("PROVENANCE_MISMATCH", f"Invalid JSON in provenance.json: {exc}") from exc
    if not isinstance(prov, dict):
        raise dag.EchoDagError("PROVENANCE_MISMATCH", "provenance.json must be a JSON object.")

    # C1: Bind untrusted on-disk provenance strictly to the owner-approved L3 hash, root, and modality
    if expected_l3_hash is not None and prov.get("l3_node_hash") != expected_l3_hash:
        raise dag.EchoDagError(
            "PROVENANCE_MISMATCH",
            f"Bundle provenance l3_node_hash ({prov.get('l3_node_hash')}) does not match expected ({expected_l3_hash}).",
        )
    if expected_modality is not None and prov.get("modality") != expected_modality:
        raise dag.EchoDagError(
            "PROVENANCE_MISMATCH",
            f"Bundle provenance modality ({prov.get('modality')}) does not match expected ({expected_modality}).",
        )

    l3_ref = prov.get("l3_node_hash")
    if not isinstance(l3_ref, str) or not l3_ref:
        raise dag.EchoDagError("INVALID_L3_REF", "provenance.json missing valid l3_node_hash.")
    l3 = ledger._get_node_readonly(l3_ref)
    if l3.get("layer") != "L3_COMPOSITE":
        raise dag.EchoDagError("INVALID_L3_REF", "provenance.json does not point to an L3_COMPOSITE node.")

    p = l3["payload"]
    expected_files = p["bundle_file_hashes"]
    actual_files = {
        rel: dag.sha256_hex(data)
        for rel, (data, _) in sorted(snapshot.items())
        if rel != "references/provenance.json"
    }
    if expected_files != actual_files:
        raise dag.EchoDagError(
            "BUNDLE_TAMPERED_OR_DRIFTED",
            "On-disk skill bundle file hashes do not match sealed L3 manifest.",
        )

    recomputed_root = dag.hash_composite_root(
        p["modality"],
        p["pass_index"],
        p["choreography"],
        p["stress_test"],
        p["l2_hashes"],
        actual_files,
    )
    if recomputed_root != prov.get("merkle_root") or recomputed_root != p.get("merkle_root"):
        raise dag.EchoDagError("MERKLE_ROOT_MISMATCH", "Recomputed L3 Merkle root does not match provenance.")
    if expected_merkle_root is not None and recomputed_root != expected_merkle_root:
        raise dag.EchoDagError(
            "PROVENANCE_MISMATCH",
            "Verified Merkle root does not match owner-approved Merkle root.",
        )

    sealed_at = prov.get("sealed_at")
    if not isinstance(sealed_at, str) or not UTC_STAMP_RE.fullmatch(sealed_at):
        raise dag.EchoDagError("PROVENANCE_MISMATCH", "provenance.json has invalid sealed_at timestamp.")
    expected_prov = _expected_provenance(ledger, l3, sealed_at=sealed_at)
    if (
        set(prov.keys()) != set(expected_prov.keys())
        or type(prov.get("schema_version")) is not int
        or type(prov.get("pass_index")) is not int
        or prov != expected_prov
    ):
        raise dag.EchoDagError(
            "PROVENANCE_MISMATCH",
            "Bundle provenance.json schema or lineage does not match sealed L3 node.",
        )

    ni_violations = _scan_bundle_snapshot(snapshot, skip_provenance=True)
    if ni_violations:
        raise dag.EchoDagError("NON_INTERFERENCE_VIOLATION", str(ni_violations))

    result = {
        "status": "PASS",
        "dag": dag_check,
        "modality": prov["modality"],
        "pass_index": p["pass_index"],
        "merkle_root": recomputed_root,
        "l3_node_hash": l3["hash"],
        "files_verified": len(actual_files),
        "sealed_at": sealed_at,
    }
    return result, snapshot


def verify_bundle(
    ledger: dag.EchoLedger,
    bundle_dir: Path,
    *,
    expected_l3_hash: str | None = None,
    expected_merkle_root: str | None = None,
    expected_modality: str | None = None,
) -> dict[str, Any]:
    dag.safe_path(bundle_dir)
    result, _ = _verify_bundle_with_snapshot(
        ledger,
        bundle_dir,
        expected_l3_hash=expected_l3_hash,
        expected_merkle_root=expected_merkle_root,
        expected_modality=expected_modality,
    )
    return result


def _copy_verified_bundle_to_staging(
    ledger: dag.EchoLedger,
    l3: dict[str, Any],
    staged_dir: Path,
    staging_dir: Path,
    *,
    sealed_at: str,
    verified_snapshot: dict[str, tuple[bytes, int]] | None = None,
) -> None:
    expected_files: dict[str, str] = l3["payload"]["bundle_file_hashes"]
    snapshot = (
        verified_snapshot
        if verified_snapshot is not None
        else _snapshot_bundle_files(staged_dir, include_provenance=False)
    )
    actual_non_prov = {k for k in snapshot if k != "references/provenance.json"}
    if actual_non_prov != set(expected_files):
        raise dag.EchoDagError(
            "BUNDLE_TAMPERED_OR_DRIFTED",
            "Staged bundle files changed before promotion copy.",
        )
    staging_root = staging_dir.resolve()
    for rel in sorted(expected_files):
        data, mode = snapshot[rel]
        if dag.sha256_hex(data) != expected_files[rel]:
            raise dag.EchoDagError("BUNDLE_TAMPERED_OR_DRIFTED", f"Bundle file changed during promotion: {rel}")
        dst_fp = (staging_root / rel).resolve()
        if not dst_fp.is_relative_to(staging_root):
            raise dag.EchoDagError("PATH_ESCAPE", f"Bundle path escapes staging directory: {rel}")
        dst_fp.parent.mkdir(parents=True, exist_ok=True)
        dst_fp.write_bytes(data)
        if os.name == "posix":
            os.chmod(dst_fp, stat.S_IMODE(mode) & 0o755)

    canonical_prov = _expected_provenance(ledger, l3, sealed_at=sealed_at)
    prov_text = dag._json_dumps_strict(canonical_prov, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    prov_hits = _scan_text_violations("references/provenance.json", prov_text)
    if prov_hits:
        raise dag.EchoDagError("NON_INTERFERENCE_VIOLATION", str(prov_hits))
    prov_dst = staging_root / "references" / "provenance.json"
    prov_dst.parent.mkdir(parents=True, exist_ok=True)
    prov_dst.write_text(prov_text, encoding="utf-8")


def promote_bundle(
    ledger: dag.EchoLedger,
    *,
    modality: str,
    approve_prefix: str,
    target_skills_dir: Path,
    skill_prefix: str = DEFAULT_SKILL_PREFIX,
) -> dict[str, Any]:
    skill_name = _format_skill_name(modality, skill_prefix)
    dag._assert_writable_state_path(ledger.state_dir)
    dag._assert_writable_state_path(target_skills_dir)
    verified_skills_dir = dag.safe_path(target_skills_dir)
    if verified_skills_dir.exists() and not verified_skills_dir.is_dir():
        raise dag.EchoDagError("INVALID_TARGET_DIR", f"Target skills path is not a directory: {verified_skills_dir}")

    prefix = approve_prefix.strip()
    if len(prefix) < 12 or not re.match(r"^[a-f0-9]+$", prefix):
        raise dag.EchoDagError(
            "APPROVAL_PREFIX_INVALID",
            "Owner approval requires at least a 12-character lowercase hex Merkle root prefix.",
        )
    mod_l3s = [
        n
        for n in ledger._iter_nodes_readonly("L3_COMPOSITE")
        if n["payload"].get("modality") == modality
    ]
    if not mod_l3s:
        raise dag.EchoDagError("APPROVAL_HASH_MISMATCH", f"No sealed L3 roots exist for modality '{modality}'.")

    latest_pass = max(int(n["payload"]["pass_index"]) for n in mod_l3s)
    matching = [n for n in mod_l3s if n["payload"].get("merkle_root", "").startswith(prefix)]
    if not matching:
        raise dag.EchoDagError(
            "APPROVAL_HASH_MISMATCH",
            f"No sealed L3 root for modality '{modality}' matches prefix '{prefix}'.",
        )
    if len(matching) > 1:
        raise dag.EchoDagError("AMBIGUOUS_APPROVAL_PREFIX", "Multiple sealed roots match that prefix.")

    l3 = matching[0]
    if int(l3["payload"]["pass_index"]) < latest_pass:
        raise dag.EchoDagError(
            "SUPERSEDED_PASS_BLOCKED",
            f"Pass {l3['payload']['pass_index']} is superseded by pass {latest_pass}; approve the active root instead.",
        )

    staged_dir = dag.safe_path(Path(l3["payload"]["bundle_dir"]))
    verify_result, verified_snapshot = _verify_bundle_with_snapshot(
        ledger,
        staged_dir,
        expected_l3_hash=l3["hash"],
        expected_merkle_root=l3["payload"]["merkle_root"],
        expected_modality=modality,
    )

    verified_skills_dir.mkdir(parents=True, exist_ok=True)
    target_root = verified_skills_dir.resolve()
    raw_dest = target_root / skill_name
    if raw_dest.is_symlink():
        raise dag.EchoDagError(
            "SYMLINK_IN_TARGET",
            f"Refusing to follow or destroy symlinked destination: {raw_dest}",
        )
    dest = raw_dest.resolve()
    if dest.parent != target_root or dest != raw_dest:
        raise dag.EchoDagError("PATH_ESCAPE", f"Target skill destination escapes target_skills_dir: {dest}")
    if dest.exists() and not dest.is_dir():
        raise dag.EchoDagError("INVALID_TARGET_DIR", f"Destination exists and is not a directory: {dest}")

    staging_dir = Path(tempfile.mkdtemp(prefix=f".{skill_name}.tmp.", dir=str(target_root)))
    backup_dir = target_root / f".{skill_name}.old.{uuid.uuid4().hex[:8]}"
    try:
        _copy_verified_bundle_to_staging(
            ledger,
            l3,
            staged_dir,
            staging_dir,
            sealed_at=verify_result["sealed_at"],
            verified_snapshot=verified_snapshot,
        )
        if dest.exists():
            os.replace(dest, backup_dir)
            try:
                os.replace(staging_dir, dest)
            except Exception:
                if backup_dir.exists() and not dest.exists():
                    os.replace(backup_dir, dest)
                raise
            shutil.rmtree(backup_dir, ignore_errors=True)
        else:
            os.replace(staging_dir, dest)
    finally:
        if staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)

    receipt = {
        "schema_version": 1,
        "promoted_at": dag.utc_now(),
        "modality": modality,
        "pass_index": l3["payload"]["pass_index"],
        "skill_name": skill_name,
        "merkle_root": verify_result["merkle_root"],
        "l3_node_hash": l3["hash"],
        "staged_dir": str(staged_dir),
        "target_dir": str(dest),
        "approval_prefix": prefix,
    }
    ledger.ensure_dirs()
    promo_log = ledger.state_dir / "promotions.jsonl"
    dag.append_jsonl(promo_log, receipt, state_dir=ledger.state_dir)
    return {"status": "PROMOTED", **receipt}


def _normalize_lane_weights(
    raw_weights: dict[str, float],
    *,
    min_weight: float = MIN_LANE_WEIGHT,
    precision: int = LANE_WEIGHT_PRECISION,
) -> dict[str, float]:
    """Normalize lane weights to mean 1.0 while keeping every persisted rounded weight >= min_weight."""
    keys = sorted(raw_weights)
    if not keys:
        raise dag.EchoDagError("INVALID_SPEC", "Lane weights must be non-empty.")
    target_total = float(len(keys))
    fixed: dict[str, float] = {}
    free: dict[str, float] = {k: float(raw_weights[k]) for k in keys}
    scaled: dict[str, float] = {}

    while free:
        rem_total = target_total - len(fixed) * min_weight
        free_sum = sum(free.values())
        if not math.isfinite(free_sum) or free_sum <= 0.0:
            raise dag.EchoDagError("INVALID_SPEC", "Normalized lane weight total is non-finite.")
        trial = {k: (v / free_sum) * rem_total for k, v in free.items()}
        if any(not math.isfinite(val) for val in trial.values()):
            raise dag.EchoDagError("INVALID_SPEC", "Normalized lane weight is non-finite.")
        newly_floored = [k for k, val in trial.items() if val <= min_weight]
        if not newly_floored:
            scaled = trial
            break
        for k in newly_floored:
            fixed[k] = min_weight
            del free[k]

    return {
        k: max(min_weight, round(fixed[k] if k in fixed else scaled[k], precision))
        for k in keys
    }


def calibrate_lane_weight(
    ledger: dag.EchoLedger,
    *,
    lane_id: str,
    reward: float,
    eta: float = 0.25,
    lanes_path: Path | None = None,
) -> dict[str, Any]:
    lanes = dag.load_lanes(lanes_path)
    if lane_id not in lanes:
        raise dag.EchoDagError("UNKNOWN_LANE", f"Unknown lane_id: {lane_id}")
    reward_val = _require_finite_number(reward, "reward", code="INVALID_REWARD", min_val=-1.0, max_val=1.0)
    eta_val = _require_finite_number(eta, "eta", code="INVALID_SPEC", min_val=0.0)
    try:
        multiplier = math.exp(eta_val * reward_val)
    except OverflowError as exc:
        raise dag.EchoDagError("INVALID_SPEC", "Calibration step eta * reward overflowed.") from exc
    if not math.isfinite(multiplier) or multiplier <= 0.0:
        raise dag.EchoDagError("INVALID_SPEC", "Calibration multiplier must be finite and positive.")

    ledger.ensure_dirs()
    weights = load_lane_weights(ledger, lanes_path=lanes_path)
    updated_val = float(weights[lane_id]) * multiplier
    if not math.isfinite(updated_val):
        raise dag.EchoDagError("INVALID_SPEC", "Updated lane weight is non-finite.")
    if updated_val <= 0.0:
        updated_val = sys.float_info.min
    weights[lane_id] = updated_val
    weights = _normalize_lane_weights(weights)

    doc = {
        "schema_version": 1,
        "updated_at": dag.utc_now(),
        "eta": eta_val,
        "last_update": {"lane_id": lane_id, "reward": reward_val},
        "weights": weights,
    }
    dag._atomic_write_text(
        ledger.state_dir / "lane-weights.json",
        dag._json_dumps_strict(doc, indent=2, sort_keys=True) + "\n",
        private=True,
    )
    return doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Echo submodular 4-5x fusion, verification, and promotion CLI.")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override Echo DAG state directory.")
    parser.add_argument("--lanes-path", type=Path, default=None, help="Override discovery lane registry JSON path.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_reg = sub.add_parser("register-synopsis", help="Register a distilled L2 synopsis bound to a cleared L1 receipt.")
    p_reg.add_argument("--l1-hash", required=True)
    p_reg.add_argument("--modality", required=True)
    p_reg.add_argument("--title", required=True)
    p_reg.add_argument("--synopsis-file", type=Path, required=True)
    p_reg.add_argument("--morphism-json", type=Path, required=True)
    p_reg.add_argument("--coverage-json", type=Path, required=True)
    p_reg.add_argument("--invariants-json", type=Path, default=None)

    p_sel = sub.add_parser("select", help="Run greedy submodular 4-5x selection over L2 synopses.")
    p_sel.add_argument("--modality", required=True)
    p_sel.add_argument("--spec", type=Path, required=True)

    p_seal = sub.add_parser("seal", help="Validate and Merkle-seal a staged 4-5x composite skill bundle.")
    p_seal.add_argument("--modality", required=True)
    p_seal.add_argument("--bundle-dir", type=Path, required=True)
    p_seal.add_argument("--choreography", type=Path, required=True)
    p_seal.add_argument("--stress-test", type=Path, required=True)
    p_seal.add_argument("--spec", type=Path, required=True)
    p_seal.add_argument("--synopses", required=True, help="Comma-separated L2 hashes (4 or 5).")
    p_seal.add_argument("--skill-prefix", default=DEFAULT_SKILL_PREFIX, help="Prefix for composite skill name (default: echo).")

    p_ver = sub.add_parser("verify", help="Verify Merkle DAG and optional staged/promoted bundle integrity.")
    p_ver.add_argument("--bundle", type=Path, default=None)

    p_pro = sub.add_parser("promote", help="Promote a verified staged bundle with explicit owner Merkle approval.")
    p_pro.add_argument("--modality", required=True)
    p_pro.add_argument("--approve", required=True, help=">=12-char lowercase hex Merkle root prefix.")
    p_pro.add_argument("--target-skills-dir", type=Path, default=Path.home() / ".agents" / "skills")
    p_pro.add_argument("--skill-prefix", default=DEFAULT_SKILL_PREFIX, help="Prefix for promoted skill directory (default: echo).")

    p_cal = sub.add_parser("calibrate", help="Update multiplicative lane weights from observed outcomes.")
    p_cal.add_argument("--lane", required=True)
    p_cal.add_argument("--reward", type=float, required=True)

    args = parser.parse_args(argv)
    ledger = dag.EchoLedger(args.state_dir)

    try:
        if args.cmd == "register-synopsis":
            extra_inv = dag._read_bounded_json_file(args.invariants_json) if args.invariants_json else None
            out = register_synopsis(
                ledger,
                l1_hash=args.l1_hash,
                modality=args.modality,
                title=args.title,
                synopsis_text=dag._read_bounded_regular_file(args.synopsis_file),
                morphism=dag._read_bounded_json_file(args.morphism_json),
                coverage=dag._read_bounded_json_file(args.coverage_json),
                extra_invariants=extra_inv,
            )
        elif args.cmd == "select":
            dag.validate_modality(args.modality)
            spec = dag._read_bounded_json_file(args.spec)
            if not isinstance(spec, dict):
                raise dag.EchoDagError("INVALID_SPEC", "--spec must contain a JSON object.")
            l2s = [
                {
                    "hash": n["hash"],
                    "title": n["payload"].get("title", ""),
                    "lane_id": n["payload"].get("lane_id"),
                    "synopsis": n["payload"].get("synopsis", ""),
                    "invariants": n["payload"].get("invariants", []),
                    "coverage": n["payload"].get("coverage", {}),
                }
                for n in sorted(
                    ledger._iter_nodes_readonly("L2_SYNOPSIS"),
                    key=lambda item: item.get("hash", ""),
                )
                if n["payload"].get("modality") == args.modality
            ]
            out = select_orthogonal_fusion(
                l2s,
                spec["weights"],
                min_k=spec.get("min_k", 4),
                max_k=spec.get("max_k", 5),
                lam=spec.get("lambda", 0.5),
                max_jaccard=spec.get("max_jaccard", 0.45),
                lane_weights=load_lane_weights(ledger, lanes_path=args.lanes_path),
            )
        elif args.cmd == "seal":
            spec = dag._read_bounded_json_file(args.spec)
            if not isinstance(spec, dict):
                raise dag.EchoDagError("INVALID_SPEC", "--spec must contain a JSON object.")
            out = seal_composite(
                ledger,
                modality=args.modality,
                bundle_dir=args.bundle_dir,
                choreography=dag._read_bounded_json_file(args.choreography),
                stress_test=dag._read_bounded_json_file(args.stress_test),
                l2_hashes=[h.strip() for h in args.synopses.split(",") if h.strip()],
                basis_weights=spec["weights"],
                lam=spec.get("lambda", 0.5),
                max_jaccard=spec.get("max_jaccard", 0.45),
                min_delta_f=spec.get("min_delta_f", 0.02),
                skill_prefix=args.skill_prefix,
                lanes_path=args.lanes_path,
            )
        elif args.cmd == "verify":
            out = verify_bundle(ledger, args.bundle) if args.bundle else ledger.verify_integrity()
        elif args.cmd == "promote":
            out = promote_bundle(
                ledger,
                modality=args.modality,
                approve_prefix=args.approve,
                target_skills_dir=args.target_skills_dir,
                skill_prefix=args.skill_prefix,
            )
        elif args.cmd == "calibrate":
            out = calibrate_lane_weight(ledger, lane_id=args.lane, reward=args.reward, lanes_path=args.lanes_path)
        else:
            raise dag.EchoDagError("UNKNOWN_CMD", f"Unsupported command: {args.cmd}")
        print(json.dumps(out, indent=2))
        return 0
    except (dag.EchoDagError, OSError, KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
        code = getattr(exc, "code", "FUSION_ERROR")
        print(json.dumps({"status": "FAIL", "error_code": code, "message": str(exc)}, indent=2))
        return 1


if __name__ == "__main__":
    sys.exit(main())
