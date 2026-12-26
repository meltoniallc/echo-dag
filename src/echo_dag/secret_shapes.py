"""Shared credential-shape heuristics for static text and byte-stream scanners.

Values are never logged here. Patterns stay intentionally conservative: a hit is
a lead for fail-closed quarantine or review, not proof of a live secret.
"""
from __future__ import annotations

import re

# Text patterns for static secret-shape detection.
# OpenAI-style keys require a non-word lookbehind so kebab prose ("task-...", "desk-...")
# does not match the embedded "sk-" substring.
TOKEN = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_\-])sk-[A-Za-z0-9_\-]{24,}|"
    r"gh[pousr]_[A-Za-z0-9]{24,}|"
    r"github_pat_[A-Za-z0-9_]{40,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}|"
    r"AIza[0-9A-Za-z_\-]{35}|"
    r"eyJ[A-Za-z0-9_\-]{20,}\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r")"
)

# Byte patterns for binary/history scanners with stable receipt shape names.
SHAPES = (
    ("github_token", re.compile(rb"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("github_pat", re.compile(rb"github_pat_[A-Za-z0-9_]{40,}")),
    ("openai_style_key", re.compile(rb"(?<![A-Za-z0-9_\-])sk-[A-Za-z0-9_\-]{32,}")),
    ("aws_access_key", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("shopify_secret", re.compile(rb"shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}")),
    ("slack_token", re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google_api_key", re.compile(rb"AIza[0-9A-Za-z_\-]{35}")),
    ("private_key_block", re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(rb"eyJ[A-Za-z0-9_\-]{20,}\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}")),
)
