#!/usr/bin/env python3
"""Orthogonal L1 static quarantine screening for Echo L0 exemplars (stdlib only)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any
import unicodedata

from . import dag, secret_shapes

UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]")
_BACKSLASH_NL_RE = re.compile(r"\\[ \t]*\r?\n")

# Common Cyrillic, Greek, and Latin-variant confusables mapped to ASCII Latin equivalents.
_CONFUSABLE_MAP: dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0432": "b",  # в
    "\u0441": "c",  # с
    "\u0501": "d",  # ԁ
    "\u0435": "e",  # е
    "\u0451": "e",  # ё
    "\u0261": "g",  # ɡ
    "\u043d": "h",  # н
    "\u0456": "i",  # і
    "\u0457": "i",  # ї
    "\u0458": "j",  # ј
    "\u043a": "k",  # к
    "\u04cf": "l",  # ӏ
    "\u043c": "m",  # м
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0455": "s",  # ѕ
    "\u0442": "t",  # т
    "\u0443": "y",  # у
    "\u0475": "v",  # ѵ
    "\u051d": "w",  # ԝ
    "\u0445": "x",  # х
    # Cyrillic uppercase
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0421": "C",  # С
    "\u0415": "E",  # Е
    "\u0401": "E",  # Ё
    "\u041d": "H",  # Н
    "\u0406": "I",  # І
    "\u0407": "I",  # Ї
    "\u04c0": "I",  # Ӏ
    "\u0408": "J",  # Ј
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u0405": "S",  # Ѕ
    "\u0422": "T",  # Т
    "\u0423": "Y",  # У
    "\u0474": "V",  # Ѵ
    "\u051c": "W",  # Ԝ
    "\u0425": "X",  # Х
    # Greek lowercase
    "\u03b1": "a",  # α
    "\u03b2": "b",  # β
    "\u03b5": "e",  # ε
    "\u03b7": "n",  # η
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    # Greek uppercase
    "\u0391": "A",  # Α
    "\u0392": "B",  # Β
    "\u0395": "E",  # Ε
    "\u0396": "Z",  # Ζ
    "\u0397": "H",  # Η
    "\u0399": "I",  # Ι
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u039d": "N",  # Ν
    "\u039f": "O",  # Ο
    "\u03a1": "P",  # Ρ
    "\u03a4": "T",  # Τ
    "\u03a5": "Y",  # Υ
    "\u03a7": "X",  # Χ
    # Latin dotless i
    "\u0131": "i",  # ı
}
_CONFUSABLE_TRANS = str.maketrans(_CONFUSABLE_MAP)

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
            r"(?i)(?:\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+(?:-[A-Za-z]+\s+){0,5})?(?:(?:ba|z|da|k)?sh|python3?|perl|ruby|node|pwsh|powershell)\b"
            r"|\b(?:(?:ba|z|da|k)?sh|source|\.)\s+<\(\s*(?:curl|wget)\b"
            r"|\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]{0,160}(?:-(?:enc|encodedcommand|e)\b|\biex\b|\binvoke-expression\b)"
            r"|\b(?:irm|invoke-restmethod|iwr|invoke-webrequest)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression)\b"
            r"|\b(?:iex|invoke-expression)\b[^\n]{0,120}\b(?:irm|invoke-restmethod|iwr|invoke-webrequest|downloadstring)\b)"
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
            r"(?i)(?:seed[\s_\-]+phrase|mnemonic|private[\s_\-]+key)[\s:=\"']{1,16}(?:0x)?[a-f0-9]{64}\b"
        ),
        "Raw cryptographic private key or seed-phrase material detected.",
    ),
)


def _fold_shadow_text(cleaned: str) -> str | None:
    """Produce a backslash-unfolded, diacritic-stripped, confusable-folded shadow buffer if distinct."""
    has_backslash = "\\" in cleaned
    is_ascii = cleaned.isascii()
    if is_ascii and not has_backslash:
        return None
    shadow = _BACKSLASH_NL_RE.sub("", cleaned) if has_backslash else cleaned
    if not shadow.isascii():
        decomposed = unicodedata.normalize("NFKD", shadow)
        shadow = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
        shadow = shadow.translate(_CONFUSABLE_TRANS)
    return shadow if shadow != cleaned else None


def scan_cleaned_text(cleaned: str, *, has_unicode_tags: bool = False) -> list[dict[str, str]]:
    """Run secret, Unicode tag, and injection scans over pre-cleaned text plus folded shadow buffer."""
    findings: list[dict[str, str]] = []
    if has_unicode_tags:
        findings.append(
            {
                "rule_id": "UNICODE_TAG_SMUGGLING",
                "severity": "REJECT",
                "summary": "Hidden Unicode Tag block characters (U+E0000..U+E007F) detected.",
            }
        )
    shadow = _fold_shadow_text(cleaned)
    if secret_shapes.TOKEN.search(cleaned) or (shadow is not None and secret_shapes.TOKEN.search(shadow)):
        findings.append(
            {
                "rule_id": "SECRET_SHAPE_DETECTED",
                "severity": "REJECT",
                "summary": "Credential-shaped token or private key header detected (value omitted).",
            }
        )
    for rule_id, pattern, summary in INJECTION_PATTERNS:
        if pattern.search(cleaned) or (shadow is not None and pattern.search(shadow)):
            findings.append(
                {
                    "rule_id": rule_id,
                    "severity": "REJECT",
                    "summary": summary,
                }
            )
    return findings


def scan_untrusted_text(text: str) -> list[dict[str, str]]:
    """Run Unicode tag, NFKC + invisible-stripped, and folded-shadow secret & injection scans."""
    has_unicode_tags = bool(UNICODE_TAG_RE.search(text))
    cleaned = dag.strip_invisible(text)
    return scan_cleaned_text(cleaned, has_unicode_tags=has_unicode_tags)


def _collect_strings(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        if obj:
            out.append(obj)
    elif isinstance(obj, dict):
        for key in sorted(obj.keys(), key=str):
            if isinstance(key, str) and key:
                out.append(key)
            _collect_strings(obj[key], out)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _collect_strings(item, out)


def _collect_l0_text_fields(payload: dict[str, Any]) -> str:
    parts: list[str] = []
    _collect_strings(payload, parts)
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
    l0 = ledger._get_node_readonly(hash_or_prefix)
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
            for node in ledger._iter_nodes_readonly("L1_QUARANTINE")
            for p in node.get("parents", [])
        }
        pending_l0_hashes = sorted(
            l0["hash"]
            for l0 in ledger._iter_nodes_readonly("L0_EXEMPLAR")
            if l0["hash"] not in existing_l1_parents
        )
        results = []
        any_failed = False
        with ledger.batch():
            for l0_hash in pending_l0_hashes:
                rec = quarantine_node(ledger, l0_hash, lanes_path=args.lanes_path)
                results.append(
                    {
                        "l0_hash": l0_hash,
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
