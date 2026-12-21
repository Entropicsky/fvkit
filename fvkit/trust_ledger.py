"""Trust Account & 4-Bucket Evidence Auditor for formal verification suites.

Scans a formal-verification directory (e.g., ``scripts/formal`` or
``scripts/pr-quality/formal``) and optional target source root to produce:

1. An explicit **Trust Ledger** inventorying every allowlist, waiver,
   ``TRUSTED_*`` constant, inline ``TRUSTED:`` marker, broad exception handler,
   skipped/deferred check, and static-vs-Z3 split.
2. Findings classified as:
   - ``MISSING``: waiver/allowlist entry missing ticket or reason, hardcoded
     source literal instead of live repo read, or unguarded ``UNKNOWN`` pass.
   - ``STRAY``: allowlist or ``TRUSTED`` path referencing a missing file/target.
   - ``ASSUMPTION``: broad exception swallow or probe-skip escape hatch.
3. A **4-Bucket Evidence Report**: ``PROVEN``, ``TESTED``, ``TRUSTED``, and
   ``OUT_OF_SCOPE`` suitable for engineering review and stakeholder readouts.
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TRUSTED_COMMENT_RE = re.compile(r"(?:#|//|/\*|--)\s*TRUSTED(?:\([^)]*\))?:\s*(.+)")
TICKET_RE = re.compile(r"\b([A-Z]{2,6}[-#]\d+|#\d+|gh-\d+)\b")


@dataclass(frozen=True)
class LedgerFinding:
    severity: str  # MISSING | STRAY | ASSUMPTION
    domain: str
    file: str
    line: int
    symbol: str
    detail: str


@dataclass(frozen=True)
class DomainSummary:
    domain: str
    verifier_file: str
    uses_z3: bool
    has_non_vacuity_check: bool
    has_z3_optimize: bool
    has_no_z3_fallback: bool
    has_mutation_tests: bool
    has_runtime_probe: bool
    reads_live_source: bool
    trusted_constants: list[str]
    allowlist_entries: int
    inline_trusted_comments: int
    evidence_bucket: str  # PROVEN | TESTED | TRUSTED


def _rel(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


def _const_len(node: ast.AST) -> int | None:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return len(node.elts)
    if isinstance(node, ast.Dict):
        return len(node.keys)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "frozenset":
        if node.args and isinstance(node.args[0], (ast.List, ast.Tuple, ast.Set)):
            return len(node.args[0].elts)
        if node.args and isinstance(node.args[0], ast.Dict):
            return len(node.args[0].keys)
    return None


def _check_allowlist_entries(
    domain: str,
    rel_file: str,
    lineno: int,
    name: str,
    value_node: ast.AST,
    repo_root: Path | None,
    findings: list[LedgerFinding],
) -> int:
    count = 0
    if isinstance(value_node, ast.Dict):
        count = len(value_node.keys)
        for k, v in zip(value_node.keys, value_node.values):
            key_str = k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None
            val_text = ast.unparse(v) if v is not None else ""
            if key_str and repo_root and "/" in key_str and "." in Path(key_str).name:
                clean = key_str.split(":", 1)[0]
                if not (repo_root / clean).exists():
                    findings.append(
                        LedgerFinding(
                            severity="STRAY",
                            domain=domain,
                            file=rel_file,
                            line=getattr(k, "lineno", lineno),
                            symbol=name,
                            detail=f"Allowlist path `{clean}` does not exist under repo root.",
                        )
                    )
            if isinstance(v, ast.Dict):
                dict_keys = {
                    dk.value.lower()
                    for dk in v.keys
                    if isinstance(dk, ast.Constant) and isinstance(dk.value, str)
                }
                has_reason = any("reason" in dk or "why" in dk or "note" in dk or "comment" in dk for dk in dict_keys)
                has_ticket = any("ticket" in dk or "issue" in dk or "bug" in dk or "ref" in dk for dk in dict_keys)
                if not has_reason and not TICKET_RE.search(val_text):
                    findings.append(
                        LedgerFinding(
                            severity="MISSING",
                            domain=domain,
                            file=rel_file,
                            line=getattr(v, "lineno", lineno),
                            symbol=name,
                            detail=f"Entry `{key_str or '<expr>'}` lacks both a reason/note and a ticket reference.",
                        )
                    )
                elif not has_ticket and not TICKET_RE.search(val_text):
                    findings.append(
                        LedgerFinding(
                            severity="MISSING",
                            domain=domain,
                            file=rel_file,
                            line=getattr(v, "lineno", lineno),
                            symbol=name,
                            detail=f"Entry `{key_str or '<expr>'}` has a note but no tracking ticket/issue reference.",
                        )
                    )
    elif isinstance(value_node, (ast.List, ast.Tuple, ast.Set)):
        count = len(value_node.elts)
        for elt in value_node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                s = elt.value.split(":", 1)[0]
                if repo_root and "/" in s and "." in Path(s).name and not (repo_root / s).exists():
                    findings.append(
                        LedgerFinding(
                            severity="STRAY",
                            domain=domain,
                            file=rel_file,
                            line=getattr(elt, "lineno", lineno),
                            symbol=name,
                            detail=f"Allowlist entry `{s}` does not exist under repo root.",
                        )
                    )
    return count


def _audit_domain_files(
    domain: str,
    py_files: list[Path],
    primary: Path,
    formal_dir: Path,
    repo_root: Path | None,
    has_tests: bool,
    findings: list[LedgerFinding],
) -> DomainSummary:
    """Aggregate trust-ledger signals across all non-test verifier modules in a domain folder."""
    uses_z3 = False
    has_non_vacuity = False
    has_optimize = False
    has_no_z3 = False
    has_runtime_probe = False
    reads_live_source = False
    trusted_constants: list[str] = []
    allowlist_entries = 0
    inline_trusted = 0
    rel_primary = _rel(primary, repo_root or formal_dir)

    for vpath in py_files:
        text = vpath.read_text(encoding="utf-8", errors="ignore")
        rel_file = _rel(vpath, repo_root or formal_dir)
        tree = ast.parse(text, filename=str(vpath))

        uses_z3 |= bool(re.search(r"\bimport\s+z3\b|\bfrom\s+z3\b|z3\.Solver|z3\.Optimize|z3_mod\.", text))
        has_non_vacuity |= bool(
            re.search(r"(non[-_ ]?vacu|sanity|antecedent|positive.?control|check_z3_sanity)", text, re.I)
        )
        has_optimize |= bool(re.search(r"\.Optimize\(", text))
        has_no_z3 |= bool(re.search(r"--no-z3|no_z3|stdlib_fallback|fallback", text, re.I))
        has_runtime_probe |= bool(re.search(r"(stripTypeScriptTypes|subprocess\.run.*node|verify_.*pbt\.mjs|fast-check)", text))
        reads_live_source |= bool(re.search(r"(read_text|open\(|repo_root\s*/)", text))

        for idx, line in enumerate(text.splitlines(), start=1):
            m = TRUSTED_COMMENT_RE.search(line)
            if m:
                inline_trusted += 1
                if len(m.group(1).strip()) < 8:
                    findings.append(
                        LedgerFinding(
                            severity="MISSING",
                            domain=domain,
                            file=rel_file,
                            line=idx,
                            symbol="TRUSTED",
                            detail="Inline TRUSTED comment is too terse to explain why the assumption is safe.",
                        )
                    )
            if re.search(r"SKIP_[A-Z_]*PROBE|IGNORE_[A-Z_]*ERROR", line) and "environ" in line:
                findings.append(
                    LedgerFinding(
                        severity="ASSUMPTION",
                        domain=domain,
                        file=rel_file,
                        line=idx,
                        symbol="skip-env-hatch",
                        detail=f"Environment escape hatch detected: `{line.strip()[:100]}`.",
                    )
                )

        for node in ast.walk(tree):
            target_name: str | None = None
            val_node: ast.AST | None = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                val_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                target_name = node.target.id
                val_node = node.value

            if target_name and val_node is not None:
                upper = target_name.upper()
                if any(tok in upper for tok in ("TRUSTED", "ALLOWLIST", "WAIVER", "DEFERRED", "EXEMPT", "SKIP_")):
                    clen = _const_len(val_node)
                    if clen is not None and clen > 0:
                        trusted_constants.append(f"{target_name} ({clen})")
                        allowlist_entries += _check_allowlist_entries(
                            domain, rel_file, node.lineno, target_name, val_node, repo_root, findings
                        )

            if isinstance(node, ast.ExceptHandler):
                is_broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"})
                if is_broad and len(node.body) == 1:
                    stmt = node.body[0]
                    if isinstance(stmt, ast.Pass):
                        findings.append(
                            LedgerFinding(
                                severity="ASSUMPTION",
                                domain=domain,
                                file=rel_file,
                                line=node.lineno,
                                symbol="except-pass",
                                detail="Broad `except ...: pass` may silently hide a verifier or parser error.",
                            )
                        )
                    elif isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant) and stmt.value.value in (True, None):
                        findings.append(
                            LedgerFinding(
                                severity="ASSUMPTION",
                                domain=domain,
                                file=rel_file,
                                line=node.lineno,
                                symbol="except-return-true",
                                detail="Broad `except` returns True/None — check that it cannot fail open.",
                            )
                        )

    if uses_z3 and not has_non_vacuity:
        findings.append(
            LedgerFinding(
                severity="MISSING",
                domain=domain,
                file=rel_primary,
                line=1,
                symbol="non-vacuity",
                detail="Uses Z3 without an explicit non-vacuity / antecedent-feasibility / positive-control check name.",
            )
        )

    if not reads_live_source:
        findings.append(
            LedgerFinding(
                severity="MISSING",
                domain=domain,
                file=rel_primary,
                line=1,
                symbol="live-source",
                detail="Verifier does not appear to read live source files from --repo-root (shadow-model risk).",
            )
        )

    bucket = "PROVEN" if (uses_z3 and has_non_vacuity and reads_live_source) else ("TESTED" if reads_live_source else "TRUSTED")
    return DomainSummary(
        domain=domain,
        verifier_file=rel_primary,
        uses_z3=uses_z3,
        has_non_vacuity_check=has_non_vacuity,
        has_z3_optimize=has_optimize,
        has_no_z3_fallback=has_no_z3,
        has_mutation_tests=has_tests,
        has_runtime_probe=has_runtime_probe,
        reads_live_source=reads_live_source,
        trusted_constants=trusted_constants,
        allowlist_entries=allowlist_entries,
        inline_trusted_comments=inline_trusted,
        evidence_bucket=bucket,
    )


def _audit_json_allowlists(formal_dir: Path, repo_root: Path | None, findings: list[LedgerFinding]) -> int:
    count = 0
    for jpath in sorted(formal_dir.rglob("*allowlist*.json")):
        rel = _rel(jpath, repo_root or formal_dir)
        domain = jpath.parent.name
        try:
            data = json.loads(jpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            findings.append(LedgerFinding("MISSING", domain, rel, 1, jpath.name, f"Unreadable allowlist JSON: {exc}"))
            continue
        entries = data if isinstance(data, list) else (data.get("entries", []) if isinstance(data, dict) else [])
        for idx, entry in enumerate(entries):
            count += 1
            if not isinstance(entry, dict):
                continue
            ticket = entry.get("ticketId") or entry.get("ticket") or entry.get("issue")
            reason = entry.get("reason") or entry.get("note")
            if not ticket or not reason:
                findings.append(
                    LedgerFinding(
                        "MISSING",
                        domain,
                        rel,
                        1,
                        str(entry.get("id", f"entry[{idx}]")),
                        "JSON allowlist entry lacks mandatory ticketId and/or reason.",
                    )
                )
            p = entry.get("path") or entry.get("file")
            if isinstance(p, str) and repo_root and not (repo_root / p).exists():
                findings.append(
                    LedgerFinding("STRAY", domain, rel, 1, str(entry.get("id", p)), f"Referenced path `{p}` missing.")
                )
    return count


def audit_formal_dir(
    formal_dir: Path,
    *,
    repo_root: Path | None = None,
    out_of_scope: list[str] | None = None,
) -> dict[str, Any]:
    formal_dir = formal_dir.resolve()
    repo_root = repo_root.resolve() if repo_root else None
    findings: list[LedgerFinding] = []
    domains: list[DomainSummary] = []

    direct_verifiers = sorted(formal_dir.glob("verify_*.py"))
    if direct_verifiers:
        all_py = sorted(
            p for p in formal_dir.glob("*.py") if p.name != "__init__.py" and not p.name.startswith("test_")
        )
        has_tests = any(formal_dir.glob("test_*.py"))
        domains.append(_audit_domain_files(formal_dir.name, all_py, direct_verifiers[0], formal_dir, repo_root, has_tests, findings))

    for sub in sorted(formal_dir.iterdir(), key=lambda p: p.name):
        if not sub.is_dir() or sub.name.startswith((".", "_")):
            continue
        verifiers = sorted(sub.glob("verify_*.py"))
        if not verifiers:
            continue
        all_py = sorted(
            p for p in sub.glob("*.py") if p.name != "__init__.py" and not p.name.startswith("test_")
        )
        has_tests = any(sub.glob("test_*.py"))
        # Prefer verify_<domain>.py matching folder slug (normalizing hyphens)
        primary = next((v for v in verifiers if v.stem == f"verify_{sub.name.replace('-', '_')}"), verifiers[0])
        domains.append(_audit_domain_files(sub.name, all_py, primary, formal_dir, repo_root, has_tests, findings))

    json_allowlist_entries = _audit_json_allowlists(formal_dir, repo_root, findings)

    buckets = {
        "PROVEN": [d.domain for d in domains if d.evidence_bucket == "PROVEN"],
        "TESTED": [d.domain for d in domains if d.evidence_bucket == "TESTED"]
        + [f"{d.domain} (mutation self-tests)" for d in domains if d.has_mutation_tests],
        "TRUSTED": [
            f"{d.domain}: {', '.join(d.trusted_constants)}" for d in domains if d.trusted_constants
        ]
        + [f"{d.domain}: inline TRUSTED comments ({d.inline_trusted_comments})" for d in domains if d.inline_trusted_comments],
        "OUT_OF_SCOPE": out_of_scope
        or [
            "Visual layout / CSS polish (use browser screenshots)",
            "UX copy & flow friction (use usability testing)",
            "Open-ended LLM prompt quality (use golden evals)",
            "Live external vendor gateway internals (use contract mocks/replay)",
        ],
    }

    counts = {
        "MISSING": sum(1 for f in findings if f.severity == "MISSING"),
        "STRAY": sum(1 for f in findings if f.severity == "STRAY"),
        "ASSUMPTION": sum(1 for f in findings if f.severity == "ASSUMPTION"),
    }
    if not domains:
        status = "EMPTY"
    elif counts["MISSING"] == 0 and counts["STRAY"] == 0:
        status = "JUSTIFIED"
    else:
        status = "NEEDS_REVIEW"

    return {
        "formalDir": str(formal_dir),
        "repoRoot": str(repo_root) if repo_root else None,
        "status": status,
        "domainCount": len(domains),
        "jsonAllowlistEntries": json_allowlist_entries,
        "findingCounts": counts,
        "domains": [asdict(d) for d in domains],
        "buckets": buckets,
        "findings": [asdict(f) for f in findings],
    }


def format_markdown(report: dict[str, Any]) -> str:
    fc = report["findingCounts"]
    lines = [
        "# Trust Ledger & 4-Bucket Evidence Report",
        "",
        f"- **Trust Account Status:** `{report['status']}`",
        f"- **Domains Audited:** `{report['domainCount']}`",
        f"- **Findings:** `MISSING={fc['MISSING']}` · `STRAY={fc['STRAY']}` · `ASSUMPTION={fc['ASSUMPTION']}`",
        "",
        "## Domain Matrix",
        "",
        "| Domain | Bucket | Z3 | Non-Vacuity | Optimize | `--no-z3` | Probe | Live Source | Mutation Tests | Trusted Items |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for d in report["domains"]:
        tc = ", ".join(d["trusted_constants"]) if d["trusted_constants"] else "—"
        lines.append(
            f"| `{d['domain']}` | `{d['evidence_bucket']}` | {'yes' if d['uses_z3'] else 'no'} | "
            f"{'yes' if d['has_non_vacuity_check'] else 'no'} | {'yes' if d['has_z3_optimize'] else 'no'} | "
            f"{'yes' if d['has_no_z3_fallback'] else 'no'} | {'yes' if d['has_runtime_probe'] else 'no'} | "
            f"{'yes' if d['reads_live_source'] else 'no'} | {'yes' if d['has_mutation_tests'] else 'no'} | {tc} |"
        )
    lines.extend(["", "## 4-Bucket Evidence Summary", ""])
    for bucket, items in report["buckets"].items():
        lines.append(f"### {bucket}")
        if items:
            for item in items:
                lines.append(f"- {item}")
        else:
            lines.append("- *(none)*")
        lines.append("")
    if report["findings"]:
        lines.extend(["## Ledger Findings", "", "| Severity | Domain | Location | Symbol | Detail |", "| --- | --- | --- | --- | --- |"])
        for f in report["findings"]:
            lines.append(
                f"| `{f['severity']}` | `{f['domain']}` | `{f['file']}:{f['line']}` | `{f['symbol']}` | {f['detail']} |"
            )
    return "\n".join(lines) + "\n"


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2)
