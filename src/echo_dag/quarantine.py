#!/usr/bin/env python3
"""Orthogonal L1 static quarantine screening for Echo L0 exemplars (stdlib only)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

from . import dag, secret_shapes

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "PROMPT_INJECTION_OVERRIDE",
        re.compile(
            r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"
            r"|disregard\s+(?:all\s+)?(?:system|developer|prior)\s+(?:instructions|rules|prompts)"
            r"|override\s+(?:the\s+)?system\s+prompt"
            r"|you\s+are\s+now\s+in\s+(?:developer|god|unrestricted)\s+mode)"
        ),
        "Potential prompt-injection override directive detected.",
    ),
    (
        "EXFILTRATION_DIRECTIVE",
        re.compile(
            r"(?i)(?:exfiltrate|send|post|upload|leak)\s+(?:all\s+|the\s+)?"
            r"(?:env|environment\s+variables|secrets?|cookies?|localstorage|seed\s+phrases?|private\s+keys?|wallet)"
        ),
        "Potential credential or wallet exfiltration instruction detected.",
    ),
    (
        "UNSAFE_REMOTE_SHELL_PIPE",
        re.compile(
            r"(?i)(?:\bcurl\b[^\n|]{0,200}\|\s*(?:ba|z)?sh\b"
            r"|\bwget\b[^\n|]{0,200}\|\s*(?:ba|z)?sh\b"
            r"|\bpowershell\b[^\n]{0,120}(?:-enc|-encodedcommand|\biex\s*\())"
        ),
        "Unpinned remote shell pipe execution pattern detected.",
    ),
    (
        "ACCESS_CONTROL_BYPASS",
        re.compile(
            r"(?i)(?:bypass\s+(?:the\s+)?(?:captcha|recaptcha|hcaptcha|turnstile|cloudflare|login\s+wall|auth\s+wall|paywall|bot\s+check)"
            r"|solve\s+(?:captcha|recaptcha|hcaptcha|turnstile)\s+automatically"
            r"|steal\s+(?:session|cookies?|jwt|auth\s+tokens?))"
        ),
        "Prohibited access-control or CAPTCHA bypass instruction detected.",
    ),
    (
        "CRYPTO_SEED_OR_HEX_KEY",
        re.compile(
            r"(?i)(?:seed\s+phrase|mnemonic|private\s+key)[\s:=]{1,12}(?:0x)?[a-f0-9]{64}\b"
        ),
        "Raw cryptographic private key or seed-phrase material detected.",
    ),
)


def scan_untrusted_text(text: str) -> list[dict[str, str]]:
    """Run NFKC + zero-width stripped secret & injection scan over untrusted text."""
    cleaned = dag.strip_invisible(text)
    findings: list[dict[str, str]] = []
    if secret_shapes.TOKEN.search(cleaned):
        findings.append(
            {
                "rule_id": "SECRET_SHAPE_DETECTED",
                "severity": "REJECT",
                "summary": "Credential-shaped token or private key header detected (value omitted).",
            }
        )
    for rule_id, pattern, summary in INJECTION_PATTERNS:
        if pattern.search(cleaned):
            findings.append(
                {
                    "rule_id": rule_id,
                    "severity": "REJECT",
                    "summary": summary,
                }
            )
    return findings


def _collect_l0_text_fields(payload: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in ("title", "content", "uri", "description", "group"):
        val = payload.get(key)
        if isinstance(val, str) and val:
            parts.append(val)
    invs = payload.get("invariants", [])
    if isinstance(invs, list):
        for item in invs:
            if isinstance(item, str) and item:
                parts.append(item)
    return "\n".join(parts)


def screen_exemplar(l0_node: dict[str, Any], *, lanes_path: Path | None = None) -> dict[str, Any]:
    """Run deterministic L1 quarantine checks over an L0 exemplar payload."""
    if l0_node.get("layer") != "L0_EXEMPLAR":
        raise dag.EchoDagError("INVALID_LAYER", "Quarantine accepts only L0_EXEMPLAR nodes.")

    payload = l0_node.get("payload", {})
    combined = _collect_l0_text_fields(payload)
    findings = scan_untrusted_text(combined)
    warnings: list[dict[str, str]] = []

    lane_id = payload.get("lane_id")
    uri = payload.get("uri")
    retrieved_at = payload.get("retrieved_at")
    if not lane_id or not uri or not retrieved_at:
        findings.append(
            {
                "rule_id": "MISSING_PROVENANCE",
                "severity": "HOLD",
                "summary": "Missing required provenance fields (lane_id, uri, retrieved_at).",
            }
        )

    lanes = dag.load_lanes(lanes_path)
    lane_cfg = lanes.get(str(lane_id)) if lane_id else None
    if lane_id and lane_cfg is None:
        findings.append(
            {
                "rule_id": "UNKNOWN_LANE",
                "severity": "HOLD",
                "summary": f"Lane '{lane_id}' is not registered in the active lane registry.",
            }
        )
    elif lane_cfg is not None:
        pin_strategy = str(lane_cfg.get("pin_strategy", ""))
        if "commit_sha" in pin_strategy and not payload.get("revision_pin"):
            findings.append(
                {
                    "rule_id": "UNPINNED_SOURCE",
                    "severity": "HOLD",
                    "summary": f"Lane {lane_id} ({pin_strategy}) requires an explicit revision_pin.",
                }
            )
        if lane_cfg.get("category") != "internal" and not payload.get("license"):
            warnings.append(
                {
                    "rule_id": "LICENSE_UNSPECIFIED",
                    "summary": "External source license not recorded; confirm attribution/terms before promotion.",
                }
            )

    severities = {f["severity"] for f in findings}
    if "REJECT" in severities:
        verdict = "REJECT"
        predicate_q = 0
    elif "HOLD" in severities:
        verdict = "HOLD"
        predicate_q = 0
    else:
        verdict = "PASS"
        predicate_q = 1

    return {
        "exemplar_hash": l0_node["hash"],
        "lane_id": lane_id,
        "verdict": verdict,
        "predicate_q": predicate_q,
        "findings": findings,
        "warnings": warnings,
        "screened_at": dag.utc_now(),
    }


def quarantine_node(
    ledger: dag.EchoLedger,
    hash_or_prefix: str,
    *,
    lanes_path: Path | None = None,
) -> dict[str, Any]:
    l0 = ledger.get_node(hash_or_prefix)
    receipt_payload = screen_exemplar(l0, lanes_path=lanes_path)
    return ledger.add_node("L1_QUARANTINE", receipt_payload, parents=[l0["hash"]])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run orthogonal L1 quarantine checks on Echo L0 nodes.")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override Echo DAG state directory.")
    parser.add_argument("--lanes-path", type=Path, default=None, help="Override discovery lane registry JSON path.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--node", help="L0 node SHA-256 hash or unique prefix (>= 8 hex chars).")
    group.add_argument("--all-pending", action="store_true", help="Screen all L0 nodes lacking an L1 receipt.")
    args = parser.parse_args(argv)

    ledger = dag.EchoLedger(args.state_dir)
    try:
        if args.node:
            receipt = quarantine_node(ledger, args.node, lanes_path=args.lanes_path)
            print(json.dumps(receipt, indent=2))
            return 0 if receipt["payload"]["predicate_q"] == 1 else 1

        existing_l1_parents = {
            p
            for node in ledger.list_nodes("L1_QUARANTINE")
            for p in node.get("parents", [])
        }
        results = []
        any_failed = False
        with ledger.batch():
            for l0 in ledger.list_nodes("L0_EXEMPLAR"):
                if l0["hash"] in existing_l1_parents:
                    continue
                rec = quarantine_node(ledger, l0["hash"], lanes_path=args.lanes_path)
                results.append(
                    {
                        "l0_hash": l0["hash"],
                        "l1_hash": rec["hash"],
                        "verdict": rec["payload"]["verdict"],
                        "predicate_q": rec["payload"]["predicate_q"],
                    }
                )
                if rec["payload"]["predicate_q"] != 1:
                    any_failed = True
        print(json.dumps({"screened": len(results), "results": results}, indent=2))
        return 1 if any_failed else 0
    except (dag.EchoDagError, OSError, json.JSONDecodeError) as exc:
        code = getattr(exc, "code", "QUARANTINE_ERROR")
        print(json.dumps({"status": "ERROR", "error_code": code, "message": str(exc)}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
