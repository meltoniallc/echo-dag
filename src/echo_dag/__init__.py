"""echo-dag: Content-addressed 4-layer Merkle DAG, static quarantine, and submodular skill fusion."""
from __future__ import annotations

import importlib
from typing import Any

__version__ = "0.1.0"

_EXPORTS: dict[str, tuple[str, str]] = {
    "EchoDagError": ("echo_dag.dag", "EchoDagError"),
    "EchoLedger": ("echo_dag.dag", "EchoLedger"),
    "FUSION_DOMAIN_PREFIX": ("echo_dag.dag", "FUSION_DOMAIN_PREFIX"),
    "LAYER_RANK": ("echo_dag.dag", "LAYER_RANK"),
    "NODE_DOMAIN_PREFIX": ("echo_dag.dag", "NODE_DOMAIN_PREFIX"),
    "canonical_json": ("echo_dag.dag", "canonical_json"),
    "canonical_text": ("echo_dag.dag", "canonical_text"),
    "default_lanes_path": ("echo_dag.dag", "default_lanes_path"),
    "default_state_dir": ("echo_dag.dag", "default_state_dir"),
    "hash_composite_root": ("echo_dag.dag", "hash_composite_root"),
    "hash_file": ("echo_dag.dag", "hash_file"),
    "hash_node": ("echo_dag.dag", "hash_node"),
    "hash_text": ("echo_dag.dag", "hash_text"),
    "ingest_exemplar": ("echo_dag.dag", "ingest_exemplar"),
    "load_lanes": ("echo_dag.dag", "load_lanes"),
    "parse_top_level_frontmatter": ("echo_dag.dag", "parse_top_level_frontmatter"),
    "safe_path": ("echo_dag.dag", "safe_path"),
    "sha256_hex": ("echo_dag.dag", "sha256_hex"),
    "strip_invisible": ("echo_dag.dag", "strip_invisible"),
    "utc_now": ("echo_dag.dag", "utc_now"),
    "validate_modality": ("echo_dag.dag", "validate_modality"),
    "INJECTION_PATTERNS": ("echo_dag.quarantine", "INJECTION_PATTERNS"),
    "quarantine_node": ("echo_dag.quarantine", "quarantine_node"),
    "scan_cleaned_text": ("echo_dag.quarantine", "scan_cleaned_text"),
    "scan_untrusted_text": ("echo_dag.quarantine", "scan_untrusted_text"),
    "screen_exemplar": ("echo_dag.quarantine", "screen_exemplar"),
    "calibrate_lane_weight": ("echo_dag.fusion", "calibrate_lane_weight"),
    "check_bundle_hygiene": ("echo_dag.fusion", "check_bundle_hygiene"),
    "check_minimax_critique": ("echo_dag.fusion", "check_minimax_critique"),
    "check_non_interference": ("echo_dag.fusion", "check_non_interference"),
    "check_typed_morphisms": ("echo_dag.fusion", "check_typed_morphisms"),
    "compute_invariant_recall": ("echo_dag.fusion", "compute_invariant_recall"),
    "extract_shingles": ("echo_dag.fusion", "extract_shingles"),
    "jaccard_similarity": ("echo_dag.fusion", "jaccard_similarity"),
    "load_lane_weights": ("echo_dag.fusion", "load_lane_weights"),
    "promote_bundle": ("echo_dag.fusion", "promote_bundle"),
    "register_synopsis": ("echo_dag.fusion", "register_synopsis"),
    "score_subset": ("echo_dag.fusion", "score_subset"),
    "seal_composite": ("echo_dag.fusion", "seal_composite"),
    "select_orthogonal_fusion": ("echo_dag.fusion", "select_orthogonal_fusion"),
    "verify_bundle": ("echo_dag.fusion", "verify_bundle"),
}

__all__ = ["__version__", *sorted(_EXPORTS)]


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module 'echo_dag' has no attribute {name!r}")
    module_name, attr_name = target
    mod = importlib.import_module(module_name)
    value = getattr(mod, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
