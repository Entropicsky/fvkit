"""Syntax-aware automated code mutation engine for formal verification gates.

Generates single-site behavioral mutations on target production files
(TypeScript, JavaScript, C#, Python, SQL), runs the repository's formal
verifier command against an isolated temp overlay copy, and strictly classifies
outcomes:

- ``killed``: verifier returned exit code ``1`` (caught the injected bug).
- ``survived``: verifier returned exit code ``0`` (real blind spot or equivalent mutant).
- ``unviable``: verifier returned exit code ``2`` or ``3`` (parse/usage/anchor error;
  never counted as killed!).
- ``timeout`` / ``error``: timed out or unexpected exit code.
"""

from __future__ import annotations

import ast
import concurrent.futures
import json
import os
import random
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# Operators ordered longest-first to avoid partial matches.
CS_TS_OPS: list[tuple[str, str, str]] = [
    ("===", "!==", "eq_flip"),
    ("!==", "===", "neq_flip"),
    ("==", "!=", "eq_flip"),
    ("!=", "==", "neq_flip"),
    (">=", ">", "rel_boundary"),
    ("<=", "<", "rel_boundary"),
    (">", ">=", "rel_boundary"),
    ("<", "<=", "rel_boundary"),
    ("&&", "||", "bool_conn"),
    ("||", "&&", "bool_conn"),
]

SQL_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b", re.I), "DISABLE ROW LEVEL SECURITY", "sql_rls_disable"),
    (re.compile(r"\bsecurity_invoker\s*=\s*true\b", re.I), "security_invoker = false", "sql_security_invoker"),
    (re.compile(r"\bWITH\s+CHECK\b", re.I), "/* MUTATED_CHECK */", "sql_with_check"),
    (re.compile(r"\bIS\s+NOT\s+NULL\b", re.I), "IS NULL", "sql_null_flip"),
    (re.compile(r"\bAND\b"), "OR", "sql_bool_conn"),
    (re.compile(r"\bOR\b"), "AND", "sql_bool_conn"),
    (re.compile(r">="), ">", "sql_rel_boundary"),
    (re.compile(r"<="), "<", "sql_rel_boundary"),
]

SKIP_LINE_PREFIXES = ("//", "/*", "*", "#", "--", "import ", "export type ", "using ", "namespace ", "from ")
NOISY_TS_CONTEXT = re.compile(r"(interface\s+\w+|type\s+\w+\s*=|import\s*\(|console\.|logger\.|@param|@returns)")


@dataclass(frozen=True)
class MutantSite:
    id: str
    file: str
    line: int
    col: int
    kind: str
    before: str
    after: str
    mutated_text: str


@dataclass(frozen=True)
class MutantResult:
    id: str
    file: str
    line: int
    kind: str
    before: str
    after: str
    outcome: str  # killed | survived | unviable | timeout | error
    exit_code: int | None
    duration_ms: float
    stdout_tail: str
    stderr_tail: str


def _is_in_string_or_comment(line: str, col: int, ext: str) -> bool:
    """Fast lexical guard skipping line comments, block-comment markers, and quoted literals."""
    prefix = line[:col]
    if ext in {".py"}:
        hash_idx = prefix.find("#")
        if hash_idx != -1:
            return True
    elif ext in {".sql"}:
        if "--" in prefix or "/*" in prefix:
            return True
    else:
        if "//" in prefix or "/*" in prefix:
            return True
    # Count unescaped quotes before col
    single = 0
    double = 0
    backtick = 0
    i = 0
    while i < col:
        ch = line[i]
        if ch == "\\" and i + 1 < col:
            i += 2
            continue
        if ch == "'" and double == 0 and backtick == 0:
            single ^= 1
        elif ch == '"' and single == 0 and backtick == 0:
            double ^= 1
        elif ch == "`" and single == 0 and double == 0:
            backtick ^= 1
        i += 1
    return bool(single or double or backtick)


def _is_inside_ts_generic(line: str, col: int, op: str) -> bool:
    """Avoid mutating `<`/`>` used for TypeScript/C# generic types, casts, or JSX tags."""
    if op not in {"<", ">"}:
        return False
    left = line[max(0, col - 1) : col]
    right = line[col + 1 : col + 2]
    # Generic openings like Array<string>, List<int?>, Dictionary<Guid, Foo>, Read<Models.Bar>(
    if op == "<" and right.isalpha() and (left.isalnum() or left in {"_", " "}):
        tail = line[col + 1 :]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_.,\s\[\]|<>?]*>", tail):
            return True
    # Generic closings like QuerySingleOrDefault<int?>(, Read<Models.TaxConfig>(, List<int>()
    if op == ">":
        if left in {"-", "="}:
            return True  # arrow function => or ->
        # Check for closing angle bracket immediately followed by `(` or `.` or whitespace+identifier (declaration)
        if right in {"(", ".", ","} and re.search(r"<[A-Za-z_][A-Za-z0-9_.,\s\[\]|<>?]*$", line[:col]):
            return True
        if left == "?" and right == "(":
            return True
        if re.search(r"<[A-Za-z_][A-Za-z0-9_.,\s\[\]|<>?]*$", line[:col]):
            return True
    # JSX closing/opening or HTML tag like <div>
    if re.search(r"</?[A-Za-z][A-Za-z0-9]*", line[max(0, col - 1) : col + 12]):
        return True
    return False


def _generate_python_mutants(text: str, rel_file: str) -> list[MutantSite]:
    """AST-based mutant discovery for Python (skips docstrings, annotations, comments)."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    lines = text.splitlines(keepends=True)
    offsets: list[int] = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))

    def abs_pos(lineno: int, col: int) -> int:
        return offsets[lineno - 1] + col

    sites: list[MutantSite] = []
    idx = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            op = node.ops[0]
            op_map = {
                ast.GtE: (">=", ">"),
                ast.Gt: (">", ">="),
                ast.LtE: ("<=", "<"),
                ast.Lt: ("<", "<="),
                ast.Eq: ("==", "!="),
                ast.NotEq: ("!=", "=="),
                ast.Is: ("is", "is not"),
                ast.IsNot: ("is not", "is"),
                ast.In: ("in", "not in"),
                ast.NotIn: ("not in", "in"),
            }
            pair = op_map.get(type(op))
            if not pair:
                continue
            src_op, dst_op = pair
            line_text = lines[node.lineno - 1]
            # Search strictly between end of left expr and start of comparator
            l_end = getattr(node.left, "end_col_offset", 0) or 0
            r_start = getattr(node.comparators[0], "col_offset", len(line_text)) or len(line_text)
            if node.left.end_lineno == node.comparators[0].lineno == node.lineno:
                seg = line_text[l_end:r_start]
                m = re.search(rf"(?<![=!<>]){re.escape(src_op)}(?![=<>])", seg)
                if m:
                    col = l_end + m.start()
                    pos = abs_pos(node.lineno, col)
                    mutated = text[:pos] + dst_op + text[pos + len(src_op) :]
                    idx += 1
                    sites.append(
                        MutantSite(
                            id=f"M{idx:04d}",
                            file=rel_file,
                            line=node.lineno,
                            col=col,
                            kind="py_compare",
                            before=line_text.strip()[:120],
                            after=(line_text[:col] + dst_op + line_text[col + len(src_op) :]).strip()[:120],
                            mutated_text=mutated,
                        )
                    )
        elif isinstance(node, ast.BoolOp) and len(node.values) >= 2:
            src_op = "and" if isinstance(node.op, ast.And) else "or"
            dst_op = "or" if src_op == "and" else "and"
            left, right = node.values[0], node.values[1]
            if left.end_lineno == right.lineno:
                ln_no = left.end_lineno
                line_text = lines[ln_no - 1]
                l_end = left.end_col_offset or 0
                r_start = right.col_offset
                seg = line_text[l_end:r_start]
                m = re.search(rf"\b{src_op}\b", seg)
                if m:
                    col = l_end + m.start()
                    pos = abs_pos(ln_no, col)
                    mutated = text[:pos] + dst_op + text[pos + len(src_op) :]
                    idx += 1
                    sites.append(
                        MutantSite(
                            id=f"M{idx:04d}",
                            file=rel_file,
                            line=ln_no,
                            col=col,
                            kind="py_bool_op",
                            before=line_text.strip()[:120],
                            after=(line_text[:col] + dst_op + line_text[col + len(src_op) :]).strip()[:120],
                            mutated_text=mutated,
                        )
                    )
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            line_text = lines[node.lineno - 1]
            seg = line_text[node.col_offset : node.col_offset + 5]
            if seg.startswith("not "):
                pos = abs_pos(node.lineno, node.col_offset)
                mutated = text[:pos] + text[pos + 4 :]
                idx += 1
                sites.append(
                    MutantSite(
                        id=f"M{idx:04d}",
                        file=rel_file,
                        line=node.lineno,
                        col=node.col_offset,
                        kind="py_not_drop",
                        before=line_text.strip()[:120],
                        after=(line_text[: node.col_offset] + line_text[node.col_offset + 4 :]).strip()[:120],
                        mutated_text=mutated,
                    )
                )
    return sites


def _find_focus_line_ranges(text: str, ext: str, focus_fns: list[str]) -> list[tuple[int, int]]:
    """Return 1-indexed inclusive (start, end) line ranges for named functions."""
    ranges: list[tuple[int, int]] = []
    if ext == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []
        wanted = set(focus_fns)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in wanted:
                end = getattr(node, "end_lineno", None) or node.lineno
                ranges.append((node.lineno, end))
        return ranges

    lines = text.splitlines()
    for fn_name in focus_fns:
        pat = re.compile(
            rf"(?:\bfunction\s+{re.escape(fn_name)}\s*\(|\bconst\s+{re.escape(fn_name)}\s*=|\b{re.escape(fn_name)}\s*(?:<[^>]+>)?\s*\()"
        )
        for idx, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith(("//", "/*", "*", "import ", "export type ")):
                continue
            if not pat.search(line):
                continue
            # Avoid matching plain call sites that never open a brace on this or next 3 lines.
            scan_start = idx
            depth = 0
            opened = False
            end_idx = idx
            for j in range(scan_start, len(lines)):
                cur = lines[j]
                # Skip simple line comments when counting braces.
                code_part = cur.split("//", 1)[0]
                if not opened and j - scan_start > 6:
                    break
                for ch in code_part:
                    if ch == "{":
                        depth += 1
                        opened = True
                    elif ch == "}" and opened:
                        depth -= 1
                        if depth == 0:
                            end_idx = j
                            break
                if opened and depth == 0:
                    ranges.append((scan_start + 1, end_idx + 1))
                    break
    return ranges


def generate_mutants(
    path: Path,
    rel_file: str,
    *,
    filter_regex: str | None = None,
    focus_fns: list[str] | None = None,
) -> list[MutantSite]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    ext = path.suffix.lower()
    filt = re.compile(filter_regex) if filter_regex else None

    allowed_ranges: list[tuple[int, int]] | None = None
    if focus_fns:
        allowed_ranges = _find_focus_line_ranges(text, ext, focus_fns)
        if not allowed_ranges:
            raise ValueError(f"focus_fn {focus_fns} matched no function definition in {rel_file}")

    def in_focus(lineno: int) -> bool:
        return allowed_ranges is None or any(lo <= lineno <= hi for lo, hi in allowed_ranges)

    if ext == ".py":
        sites = _generate_python_mutants(text, rel_file)
        return [s for s in sites if in_focus(s.line) and (not filt or filt.search(s.before))]

    lines = text.splitlines(keepends=True)
    offsets: list[int] = [0]
    for ln in lines:
        offsets.append(offsets[-1] + len(ln))

    sites = []
    idx = 0
    in_block_comment = False

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if "/*" in raw_line and "*/" not in raw_line and not _is_in_string_or_comment(raw_line, raw_line.index("/*"), ext):
            in_block_comment = True
            continue
        if in_block_comment:
            if "*/" in raw_line:
                in_block_comment = False
            continue
        if not stripped or stripped.startswith(SKIP_LINE_PREFIXES):
            continue
        if ext in {".ts", ".tsx", ".js", ".mjs"} and NOISY_TS_CONTEXT.search(stripped):
            continue
        if filt and not filt.search(stripped):
            continue
        if not in_focus(line_no):
            continue

        if ext == ".sql":
            for pat, repl, kind in SQL_PATTERNS:
                m = pat.search(raw_line)
                if not m:
                    continue
                if _is_in_string_or_comment(raw_line, m.start(), ext):
                    continue
                pos = offsets[line_no - 1] + m.start()
                mutated = text[:pos] + repl + text[pos + (m.end() - m.start()) :]
                idx += 1
                sites.append(
                    MutantSite(
                        id=f"M{idx:04d}",
                        file=rel_file,
                        line=line_no,
                        col=m.start(),
                        kind=kind,
                        before=stripped[:120],
                        after=(raw_line[: m.start()] + repl + raw_line[m.end() :]).strip()[:120],
                        mutated_text=mutated,
                    )
                )
                break
            continue

        # TS / JS / C# operator scan (one primary mutant per matched operator family per line)
        found_on_line = False
        for src_op, dst_op, kind in CS_TS_OPS:
            pattern = re.escape(src_op)
            if src_op in {"<", ">"}:
                pattern = rf"(?<![=<>-]){re.escape(src_op)}(?![=<>])"
            elif src_op in {"==", "!="}:
                pattern = rf"(?<![=!]){re.escape(src_op)}(?![=])"
            m = re.search(pattern, raw_line)
            if not m:
                continue
            col = m.start()
            if _is_in_string_or_comment(raw_line, col, ext):
                continue
            if _is_inside_ts_generic(raw_line, col, src_op):
                continue
            # Require conditional/return/assignment context for bare < or > to avoid type args
            if src_op in {"<", ">"} and not re.search(r"\b(if|while|for|return|when)\b|\?|\&\&|\|\|", stripped):
                continue
            pos = offsets[line_no - 1] + col
            mutated = text[:pos] + dst_op + text[pos + len(src_op) :]
            idx += 1
            sites.append(
                MutantSite(
                    id=f"M{idx:04d}",
                    file=rel_file,
                    line=line_no,
                    col=col,
                    kind=kind,
                    before=stripped[:120],
                    after=(raw_line[:col] + dst_op + raw_line[col + len(src_op) :]).strip()[:120],
                    mutated_text=mutated,
                )
            )
            found_on_line = True
            break

        # Also offer early-return guard inversion on `if (...) return` lines without operator hit
        if not found_on_line and re.search(r"\bif\s*\(\s*!([A-Za-z_][A-Za-z0-9_.]*)", raw_line):
            m = re.search(r"(\bif\s*\(\s*)!([A-Za-z_][A-Za-z0-9_.]*)", raw_line)
            if m and not _is_in_string_or_comment(raw_line, m.start(2) - 1, ext):
                col = m.start(2) - 1
                pos = offsets[line_no - 1] + col
                mutated = text[:pos] + text[pos + 1 :]
                idx += 1
                sites.append(
                    MutantSite(
                        id=f"M{idx:04d}",
                        file=rel_file,
                        line=line_no,
                        col=col,
                        kind="negation_drop",
                        before=stripped[:120],
                        after=(raw_line[:col] + raw_line[col + 1 :]).strip()[:120],
                        mutated_text=mutated,
                    )
                )

    return sites


def _make_overlay_copy(repo_root: Path, mutated_rel: str, mutated_text: str, work_dir: Path) -> Path:
    """Create a lightweight symlinked tree under work_dir, copying only the mutated file."""
    parts = Path(mutated_rel).parts
    for entry in repo_root.iterdir():
        if entry.name == ".git":
            continue
        dest = work_dir / entry.name
        if parts[0] != entry.name:
            os.symlink(entry, dest)
        elif len(parts) == 1:
            dest.write_text(mutated_text, encoding="utf-8")
        else:
            dest.mkdir(parents=True, exist_ok=True)
            _overlay_branch(entry, dest, parts[1:], mutated_text)
    return work_dir


def _overlay_branch(src_dir: Path, dst_dir: Path, remaining_parts: tuple[str, ...], mutated_text: str) -> None:
    target_name = remaining_parts[0]
    for entry in src_dir.iterdir():
        dest = dst_dir / entry.name
        if entry.name != target_name:
            os.symlink(entry, dest)
        elif len(remaining_parts) == 1:
            dest.write_text(mutated_text, encoding="utf-8")
        else:
            dest.mkdir(parents=True, exist_ok=True)
            _overlay_branch(entry, dest, remaining_parts[1:], mutated_text)


def _run_one_mutant(
    repo_root: Path,
    site: MutantSite,
    cmd_template: str,
    timeout_s: float,
) -> MutantResult:
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="fvkit-mut-") as td:
        overlay = _make_overlay_copy(repo_root, site.file, site.mutated_text, Path(td))
        cmd_str = cmd_template.replace("{repo_root}", shlex.quote(str(overlay)))
        args = shlex.split(cmd_str)
        try:
            proc = subprocess.run(
                args,
                cwd=overlay,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            dur = (time.perf_counter() - t0) * 1000.0
            if proc.returncode == 0:
                outcome = "survived"
            elif proc.returncode == 1:
                outcome = "killed"
            elif proc.returncode in (2, 3):
                outcome = "unviable"
            else:
                outcome = "error"
            return MutantResult(
                id=site.id,
                file=site.file,
                line=site.line,
                kind=site.kind,
                before=site.before,
                after=site.after,
                outcome=outcome,
                exit_code=proc.returncode,
                duration_ms=round(dur, 1),
                stdout_tail="\n".join(proc.stdout.splitlines()[-6:]),
                stderr_tail="\n".join(proc.stderr.splitlines()[-6:]),
            )
        except subprocess.TimeoutExpired:
            dur = (time.perf_counter() - t0) * 1000.0
            return MutantResult(
                id=site.id,
                file=site.file,
                line=site.line,
                kind=site.kind,
                before=site.before,
                after=site.after,
                outcome="timeout",
                exit_code=None,
                duration_ms=round(dur, 1),
                stdout_tail="",
                stderr_tail=f"Timed out after {timeout_s}s",
            )


def run_mutation_audit(
    repo_root: Path,
    target_files: list[str],
    cmd_template: str,
    *,
    max_mutants: int = 30,
    seed: int = 42,
    timeout_s: float = 15.0,
    workers: int = 4,
    filter_regex: str | None = None,
    focus_fns: list[str] | None = None,
) -> dict[str, Any]:
    repo_root = repo_root.resolve()
    # Baseline check: fail closed if unchanged repo fails verifier
    t_base = time.perf_counter()
    base_cmd = shlex.split(cmd_template.replace("{repo_root}", shlex.quote(str(repo_root))))
    base_proc = subprocess.run(base_cmd, cwd=repo_root, capture_output=True, text=True, timeout=timeout_s * 2, check=False)
    base_ms = round((time.perf_counter() - t_base) * 1000.0, 1)
    if base_proc.returncode != 0:
        return {
            "status": "BASELINE_FAILED",
            "baselineExitCode": base_proc.returncode,
            "baselineMs": base_ms,
            "stderrTail": "\n".join(base_proc.stderr.splitlines()[-10:]),
            "stdoutTail": "\n".join(base_proc.stdout.splitlines()[-10:]),
            "summary": {},
            "results": [],
        }

    all_sites: list[MutantSite] = []
    per_file_counts: dict[str, int] = {}
    for rel in target_files:
        fpath = (repo_root / rel).resolve()
        if not fpath.is_file():
            raise FileNotFoundError(f"Mutation target missing: {rel}")
        norm_rel = str(fpath.relative_to(repo_root))
        file_sites = generate_mutants(fpath, norm_rel, filter_regex=filter_regex, focus_fns=focus_fns)
        per_file_counts[norm_rel] = len(file_sites)
        all_sites.extend(file_sites)

    rng = random.Random(seed)
    if max_mutants > 0 and len(all_sites) > max_mutants:
        # Stratified sample across files for balanced coverage
        selected: list[MutantSite] = []
        by_file: dict[str, list[MutantSite]] = {}
        for s in all_sites:
            by_file.setdefault(s.file, []).append(s)
        for lst in by_file.values():
            rng.shuffle(lst)
        round_idx = 0
        ordered_files = list(per_file_counts.keys())
        while len(selected) < max_mutants:
            added = False
            for rel in ordered_files:
                lst = by_file.get(rel, [])
                if round_idx < len(lst):
                    selected.append(lst[round_idx])
                    added = True
                    if len(selected) >= max_mutants:
                        break
            if not added:
                break
            round_idx += 1
        sites_to_run = selected
    else:
        sites_to_run = all_sites

    t_start = time.perf_counter()
    results: list[MutantResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = [ex.submit(_run_one_mutant, repo_root, s, cmd_template, timeout_s) for s in sites_to_run]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
    results.sort(key=lambda r: (r.file, r.line, r.id))
    total_ms = round((time.perf_counter() - t_start) * 1000.0, 1)

    killed = sum(1 for r in results if r.outcome == "killed")
    survived = sum(1 for r in results if r.outcome == "survived")
    unviable = sum(1 for r in results if r.outcome == "unviable")
    timeouts = sum(1 for r in results if r.outcome == "timeout")
    errors = sum(1 for r in results if r.outcome == "error")
    judged = killed + survived
    score = round((killed / judged) * 100.0, 1) if judged > 0 else 0.0

    return {
        "status": "PASS" if (judged > 0 and survived == 0 and errors == 0 and timeouts == 0) else "GAPS_FOUND",
        "repoRoot": str(repo_root),
        "commandTemplate": cmd_template,
        "baselineMs": base_ms,
        "totalMs": total_ms,
        "seed": seed,
        "availableSitesByFile": per_file_counts,
        "summary": {
            "totalAvailable": len(all_sites),
            "executed": len(results),
            "judged": judged,
            "killed": killed,
            "survived": survived,
            "unviable": unviable,
            "timeouts": timeouts,
            "errors": errors,
            "mutationScorePct": score,
        },
        "results": [asdict(r) for r in results],
    }


def format_markdown(report: dict[str, Any]) -> str:
    if report["status"] == "BASELINE_FAILED":
        return f"# Mutation Audit — BASELINE FAILED (exit {report['baselineExitCode']})\n\n```\n{report.get('stderrTail','')}\n```\n"
    s = report["summary"]
    lines = [
        "# Code Mutation (Spec-Quality) Report",
        "",
        f"- **Status:** `{report['status']}`",
        f"- **Mutation score:** `{s['mutationScorePct']}%` (`{s['killed']}` killed / `{s['judged']}` judged; `{s['survived']}` survived, `{s['unviable']}` unviable, `{s['timeouts']}` timeout, `{s['errors']}` error)",
        f"- **Total sites discovered:** `{s['totalAvailable']}` · **Executed:** `{s['executed']}` · **Time:** `{report['totalMs']} ms` (baseline `{report['baselineMs']} ms`)",
        "",
    ]
    survivors = [r for r in report["results"] if r["outcome"] == "survived"]
    if survivors:
        lines.extend(["## Surviving Mutants (Inspect for Blind Spots vs. Equivalent)", "", "| ID | File:Line | Kind | Before | After |", "| --- | --- | --- | --- | --- |"])
        for r in survivors:
            lines.append(
                f"| `{r['id']}` | `{r['file']}:{r['line']}` | `{r['kind']}` | `{r['before'].replace('|', '\\|')}` | `{r['after'].replace('|', '\\|')}` |"
            )
    return "\n".join(lines) + "\n"


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2)
