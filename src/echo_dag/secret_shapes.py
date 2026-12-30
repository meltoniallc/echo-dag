"""Shared credential-shape heuristics for static text and byte-stream scanners.

Values are never logged here. Patterns stay intentionally conservative: a hit is
a lead for fail-closed quarantine or review, not proof of a live secret.
"""
from __future__ import annotations

import re

# Text patterns for static secret-shape detection.
# Leading non-word/hyphen lookbehinds prevent kebab-case prose false positives
# ("task-...", "desk-...") and eliminate O(n^2) backtracking on repeated prefixes (e.g. JWT).
TOKEN = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_\-])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"(?<![A-Za-z0-9_\-])sk-[A-Za-z0-9_\-]{24,}|"
    r"(?<![A-Za-z0-9_\-])gh[pousr]_[A-Za-z0-9]{24,}|"
    r"(?<![A-Za-z0-9_\-])github_pat_[A-Za-z0-9_]{40,}|"
    r"(?<![A-Za-z0-9_\-])xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"(?<![A-Za-z0-9_\-])(?:AKIA|ASIA)[0-9A-Z]{16}\b|"
    r"(?<![A-Za-z0-9_\-])shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}|"
    r"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z_\-]{35}|"
    r"(?<![A-Za-z0-9_\-])glpat-[A-Za-z0-9_\-]{20,}|"
    r"(?<![A-Za-z0-9_\-])npm_[A-Za-z0-9]{30,}|"
    r"(?<![A-Za-z0-9_\-])hf_[A-Za-z0-9]{20,}|"
    r"(?<![A-Za-z0-9_\-])xai-[A-Za-z0-9_\-]{20,}|"
    r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|"
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
    r")"
)

# Byte patterns for binary/history scanners with stable receipt shape names.
SHAPES = (
    ("github_token", re.compile(rb"(?<![A-Za-z0-9_\-])gh[pousr]_[A-Za-z0-9]{36,}")),
    ("github_pat", re.compile(rb"(?<![A-Za-z0-9_\-])github_pat_[A-Za-z0-9_]{40,}")),
    ("stripe_key", re.compile(rb"(?<![A-Za-z0-9_\-])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("openai_style_key", re.compile(rb"(?<![A-Za-z0-9_\-])sk-[A-Za-z0-9_\-]{32,}")),
    ("aws_access_key", re.compile(rb"(?<![A-Za-z0-9_\-])(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("shopify_secret", re.compile(rb"(?<![A-Za-z0-9_\-])shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}")),
    ("slack_token", re.compile(rb"(?<![A-Za-z0-9_\-])xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google_api_key", re.compile(rb"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z_\-]{35}")),
    ("gitlab_pat", re.compile(rb"(?<![A-Za-z0-9_\-])glpat-[A-Za-z0-9_\-]{20,}")),
    ("npm_token", re.compile(rb"(?<![A-Za-z0-9_\-])npm_[A-Za-z0-9]{30,}")),
    ("huggingface_token", re.compile(rb"(?<![A-Za-z0-9_\-])hf_[A-Za-z0-9]{20,}")),
    ("xai_api_key", re.compile(rb"(?<![A-Za-z0-9_\-])xai-[A-Za-z0-9_\-]{20,}")),
    ("private_key_block", re.compile(rb"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")),
    ("jwt", re.compile(rb"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
)
