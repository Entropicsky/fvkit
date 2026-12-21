"""Zero-leak privacy & secret scanner for formal verification kits.

Built cleanly with generic secret, local-path, and ticket-key rules so the
scanner itself embeds no private client or employer names. Pass an optional
``--blocklist path/to/terms.txt`` (one literal or ``re:<regex>`` per line, kept
OUTSIDE the public repo) to enforce organization- or customer-specific terms.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules", ".lake", "dist", "build"}
BINARY_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".zst",
    ".mp4",
    ".mp3",
    ".wav",
    ".woff",
    ".woff2",
    ".ico",
    ".pyc",
}

BUILTIN_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai_or_sk_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt_like_token", re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}\b")),
    ("macos_user_path", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
    ("windows_user_path", re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\")),
    ("azure_devops_url", re.compile(r"https?://dev\.azure\.com/[A-Za-z0-9_-]+", re.IGNORECASE)),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.(?:com|org|net)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ado_ticket_ref", re.compile(r"\bAB#\d{3,}\b")),
]


@dataclass(frozen=True)
class ScrubFinding:
    rule: str
    file: str
    line: int
    excerpt: str


def _load_blocklist(path: Path | None) -> list[tuple[str, re.Pattern[str]]]:
    if path is None:
        return []
    rules: list[tuple[str, re.Pattern[str]]] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        term = raw.strip()
        if not term or term.startswith("#"):
            continue
        if term.startswith("re:"):
            rules.append((f"blocklist:{idx}", re.compile(term[3:], re.IGNORECASE)))
        else:
            rules.append((f"blocklist:{term[:24]}", re.compile(re.escape(term), re.IGNORECASE)))
    return rules


def scan_directory(root: Path, *, blocklist_path: Path | None = None) -> dict[str, Any]:
    root = root.resolve()
    rules = list(BUILTIN_RULES) + _load_blocklist(blocklist_path)
    findings: list[ScrubFinding] = []
    scanned_files = 0

    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.suffix.lower() in BINARY_EXTS:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        scanned_files += 1
        rel = str(path.relative_to(root))
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule_name, pattern in rules:
                if pattern.search(line):
                    # Redact secret-shaped matches rather than echoing full tokens.
                    excerpt = line.strip()[:140]
                    if rule_name in {"aws_access_key", "github_pat", "slack_token", "openai_or_sk_key", "jwt_like_token", "private_key_block"}:
                        excerpt = f"[REDACTED {rule_name} match]"
                    findings.append(ScrubFinding(rule=rule_name, file=rel, line=line_no, excerpt=excerpt))

    return {
        "root": str(root),
        "scannedFiles": scanned_files,
        "rulesCount": len(rules),
        "findingCount": len(findings),
        "status": "PASS" if not findings else "FAIL",
        "findings": [asdict(f) for f in findings],
    }


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Scrub Audit Report",
        "",
        f"- **Status:** `{report['status']}`",
        f"- **Files scanned:** `{report['scannedFiles']}`",
        f"- **Findings:** `{report['findingCount']}`",
    ]
    if report["findings"]:
        lines.extend(["", "| Rule | Location | Excerpt |", "| --- | --- | --- |"])
        for f in report["findings"][:200]:
            excerpt = f["excerpt"].replace("|", "\\|")
            lines.append(f"| `{f['rule']}` | `{f['file']}:{f['line']}` | `{excerpt}` |")
    return "\n".join(lines) + "\n"


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2)
