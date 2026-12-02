"""Strip credentials and tokens from free text before it is persisted."""

from __future__ import annotations

import re

MARK = "[REDACTED]"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S), MARK),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), MARK),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), MARK),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), MARK),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"), MARK),
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"), MARK),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), MARK),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), MARK),
    (re.compile(r"(?i)\b(authorization\s*:\s*(?:bearer|basic|token)\s+)[^\s\"']+"), r"\1" + MARK),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}"), r"\1" + MARK),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^\s:/@\"']+:)[^\s@/\"']+(@)"), r"\1" + MARK + r"\2"),
    (
        re.compile(
            r"(?i)\b((?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|apikey|"
            r"access[_-]?key|secret[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|token|sig|signature)"
            r"\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s&;,\"']+)"
        ),
        r"\1" + MARK,
    ),
    (
        re.compile(r"(?i)((?:^|\s)(?:(?:--password|-password|-pw)(?:\s+|=)|/(?:password|p):))(\"[^\"]*\"|[^\s\"]+)"),
        r"\1" + MARK,
    ),
    (re.compile(r"(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)(\"[^\"]*\"|'[^']*')"), r"\1" + MARK),
]


def redact(text: str) -> tuple[str, int]:
    """Return (redacted_text, number_of_substitutions)."""
    total = 0
    for pattern, replacement in _PATTERNS:
        updated, count = pattern.subn(replacement, text)
        if updated != text:
            total += count
            text = updated
    return text, total
