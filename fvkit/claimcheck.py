"""Blind Back-Translation Spec-to-Intent Auditor (ClaimCheck).

Inspired by `lemmascript-claimcheck`:
1. Extracts theorem/check IDs, plain-English stated claims, and the exact
   executable Python AST body of each verifier check function.
2. Strips docstrings, comments, and claim labels before running a **blind**
   back-translation pass that describes what the code *actually* enforces
   (including missing assumptions or regex-only weaknesses).
3. Compares the blind back-translation against the stated claim to surface
   ``CONFIRMED``, ``DISPUTED``, or ``GAP`` verdicts.

Supports offline mode (default when ``--llm`` is omitted: zero-network
deterministic structural checks) and ``--llm`` (invoking a configurable CLI
such as ``gemini-api`` via ``--gemini-bin`` / ``FVKIT_GEMINI_BIN`` with
on-disk caching and strict timeouts).
"""

from __future__ import annotations

import ast
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DEFAULT_GEMINI_BIN = os.environ.get("FVKIT_GEMINI_BIN") or shutil.which("gemini-api") or "gemini-api"
DEFAULT_LLM_MODEL = "gemini-helium"
CLAIM_ID_RE = re.compile(r"\b([A-Z]{2,6}-\d+[a-z]?|T\d+[a-z]?|P\d+[a-z]?|C\d+[a-z]?)\b")
HELPER_FUNC_SKIP_RE = re.compile(
    r"^(check_z3_sanity|check_non_vacuity|check_optional_.*|check_file_exists|verify_syntax|verify_non_vacuity)$",
    re.I,
)


@dataclass(frozen=True)
class ExtractedClaim:
    claim_id: str
    function_name: str
    file: str
    line: int
    stated_claim: str
    stripped_code: str
    code_chunks: tuple[str, ...]
    uses_z3: bool
    uses_non_vacuity: bool
    uses_regex_only: bool
    reads_source: bool
    helper_names: list[str]


@dataclass(frozen=True)
class ClaimVerdict:
    claim_id: str
    function_name: str
    file: str
    line: int
    stated_claim: str
    status: str  # CONFIRMED | DISPUTED | GAP | UNCHECKED
    weakening_type: str | None
    back_translation: str
    discrepancy: str
    concrete_gap: str
    mode: str


class _StripClaimMetadata(ast.NodeTransformer):
    """Remove docstrings and literal claim/title/description kwargs so pass 1 is truly blind."""

    _CLAIM_KWARGS = {"title", "name", "description", "claim", "label"}

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        self.generic_visit(node)
        if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant) and isinstance(node.body[0].value.value, str):
            node.body = node.body[1:] or [ast.Pass()]
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_keyword(self, node: ast.keyword) -> ast.AST:
        if node.arg in self._CLAIM_KWARGS and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            node.value = ast.Constant(value="<REDACTED_CLAIM>")
            return node
        return self.generic_visit(node)


def _chunk_function_statements(
    func_node: ast.FunctionDef,
    claim_id: str,
    *,
    max_chunk_chars: int = 4800,
    max_chunks: int = 3,
    helper_snippets: list[str] | None = None,
) -> tuple[str, ...]:
    """Split a scrubbed function along top-level statement boundaries (never mid-line)."""
    import copy

    cloned = copy.deepcopy(func_node)
    cloned = _StripClaimMetadata().visit(cloned)
    cloned.name = "check_under_audit"

    args_src = ast.unparse(cloned.args)
    header = f"def check_under_audit({args_src}):"
    stmt_texts = [ast.unparse(s).replace(claim_id, "CHECK_ID") for s in cloned.body]
    if not stmt_texts:
        stmt_texts = ["pass"]

    chunks: list[str] = []
    cur_stmts: list[str] = []
    cur_len = len(header) + 1

    def flush() -> None:
        nonlocal cur_stmts, cur_len
        if not cur_stmts:
            return
        body = "\n".join("    " + ln for st in cur_stmts for ln in st.splitlines())
        part_tag = f"# Chunk {len(chunks) + 1}\n" if len(stmt_texts) > 1 else ""
        chunks.append(f"{part_tag}{header}\n{body}")
        cur_stmts = []
        cur_len = len(header) + 1

    for st in stmt_texts:
        if cur_stmts and cur_len + len(st) + 8 > max_chunk_chars:
            flush()
            if len(chunks) >= max_chunks:
                chunks[-1] += f"\n    # ... ({len(stmt_texts)} total top-level statements; cap={max_chunks} chunks)"
                break
        cur_stmts.append(st)
        cur_len += len(st) + 5
    else:
        flush()

    if helper_snippets:
        helper_block = "\n\n".join(helper_snippets).replace(claim_id, "CHECK_ID")
        if chunks and len(chunks[-1]) + len(helper_block) + 2 <= max_chunk_chars + 1500:
            chunks[-1] = chunks[-1] + "\n\n" + helper_block
        elif len(chunks) < max_chunks:
            chunks.append(helper_block[:max_chunk_chars])

    return tuple(chunks)


def _strip_claim_strings(func_node: ast.FunctionDef, claim_id: str) -> str:
    """Return scrubbed first chunk/full source without mid-line truncation for normal functions."""
    return _chunk_function_statements(func_node, claim_id, max_chunk_chars=6500, max_chunks=1)[0]


def extract_claims(verifier_path: Path, *, repo_root: Path | None = None, max_claims: int = 20) -> list[ExtractedClaim]:
    text = verifier_path.read_text(encoding="utf-8", errors="ignore")
    tree = ast.parse(text, filename=str(verifier_path))
    rel = str(verifier_path.relative_to(repo_root)) if repo_root and verifier_path.is_relative_to(repo_root) else str(verifier_path)

    all_funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    claims: list[ExtractedClaim] = []
    seen_ids: set[str] = set()

    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        if HELPER_FUNC_SKIP_RE.match(node.name):
            continue
        if not re.match(r"^(verify_|check_|prove_|run_t\d+|theorem_)", node.name):
            continue
        src = ast.unparse(node)
        if len(src) < 120:
            continue

        # Discover claim ID + stated English label from calls inside the function
        doc = (ast.get_docstring(node) or "").splitlines()[0].strip() if ast.get_docstring(node) else ""
        found_id: str | None = None
        stated: str = doc

        m_fn = re.search(r"(verify|check|prove)_([a-z]+)_?(\d+[a-z]?)", node.name, re.I)
        if m_fn:
            found_id = f"{m_fn.group(2).upper()}-{m_fn.group(3)}"

        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                for kw in sub.keywords:
                    if kw.arg == "id" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        if not found_id:
                            found_id = kw.value.value
                    if kw.arg in {"title", "name", "description", "claim", "label"} and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        if len(kw.value.value) > len(stated):
                            stated = kw.value.value
        if not found_id:
            m = CLAIM_ID_RE.search(src)
            found_id = m.group(1) if m else node.name
        if not stated:
            stated = f"Check `{node.name}` enforces its documented invariant."
        if found_id in seen_ids:
            continue
        seen_ids.add(found_id)

        uses_z3 = bool(re.search(r"\b(z3|Solver|Optimize|Bool|Int|BitVec|And|Or|Not|Implies)\b", src))
        uses_non_vac = bool(re.search(r"(sanity|non_vacu|antecedent|positive_control|check_z3_sanity)", src, re.I))
        uses_re = bool(re.search(r"\bre\.(search|match|findall|compile|sub)\b", src))
        reads_src = bool(re.search(r"(read_text|open\(|repo_root)", src))
        helpers = sorted(
            {
                sub.func.id
                for sub in ast.walk(node)
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in all_funcs and sub.func.id != node.name
            }
        )[:8]

        # Include compact helper signatures/bodies (up to 2 small helpers) across clean statement chunks.
        helper_snippets: list[str] = []
        for hname in helpers:
            hnode = all_funcs.get(hname)
            if hnode is None:
                continue
            hsrc = ast.unparse(hnode)
            if 40 <= len(hsrc) <= 1200:
                helper_snippets.append(f"# Helper `{hname}`:\n{hsrc}")
            if len(helper_snippets) >= 2:
                break
        code_chunks = _chunk_function_statements(node, found_id, helper_snippets=helper_snippets)
        stripped_body = code_chunks[0]

        claims.append(
            ExtractedClaim(
                claim_id=found_id,
                function_name=node.name,
                file=rel,
                line=node.lineno,
                stated_claim=stated[:400],
                stripped_code=stripped_body,
                code_chunks=code_chunks,
                uses_z3=uses_z3,
                uses_non_vacuity=uses_non_vac,
                uses_regex_only=(uses_re and not uses_z3),
                reads_source=reads_src,
                helper_names=helpers,
            )
        )
        if len(claims) >= max_claims:
            break

    return claims


def _offline_audit(claim: ExtractedClaim) -> ClaimVerdict:
    issues: list[str] = []
    wtype: str | None = None
    if claim.uses_regex_only:
        issues.append("Uses regex/text matching without SMT/Z3 solver proof.")
        wtype = "regex_only_check"
    if claim.uses_z3 and not claim.uses_non_vacuity:
        issues.append("Invokes Z3 without an explicit non-vacuity/sanity check inside this function.")
        wtype = wtype or "missing_non_vacuity"
    if not claim.reads_source and not claim.helper_names:
        issues.append("Function neither reads source files directly nor delegates to helper functions (verify source anchoring).")
        wtype = wtype or "unanchored_model"

    if issues:
        return ClaimVerdict(
            claim_id=claim.claim_id,
            function_name=claim.function_name,
            file=claim.file,
            line=claim.line,
            stated_claim=claim.stated_claim,
            status="DISPUTED",
            weakening_type=wtype,
            back_translation=(
                f"Static structural check (Z3={claim.uses_z3}, nonVacuity={claim.uses_non_vacuity}, "
                f"regexOnly={claim.uses_regex_only}, readsSource={claim.reads_source})."
            ),
            discrepancy=" ".join(issues),
            concrete_gap="Run --llm blind back-translation or verify helper functions manually.",
            mode="offline",
        )
    return ClaimVerdict(
        claim_id=claim.claim_id,
        function_name=claim.function_name,
        file=claim.file,
        line=claim.line,
        stated_claim=claim.stated_claim,
        status="CONFIRMED",
        weakening_type=None,
        back_translation=(
            f"Z3-backed live check (nonVacuity={claim.uses_non_vacuity}, readsSource={claim.reads_source}, helpers={claim.helper_names})."
        ),
        discrepancy="",
        concrete_gap="",
        mode="offline",
    )


def _call_llm(prompt: str, *, gemini_bin: str, model: str, cache_dir: Path | None, timeout_s: float) -> str:
    key = hashlib.sha256(f"{model}\n{prompt}".encode("utf-8")).hexdigest()[:24]
    if cache_dir:
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached = cache_dir / f"{key}.txt"
        if cached.is_file():
            return cached.read_text(encoding="utf-8")

    proc = subprocess.run(
        [gemini_bin, "generate", "-m", model, "--stream=false", prompt],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"LLM CLI exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    out = proc.stdout.strip()
    if cache_dir:
        (cache_dir / f"{key}.txt").write_text(out, encoding="utf-8")
    return out


def _extract_json_obj(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.S)
    if m:
        cleaned = m.group(1)
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned)


def _llm_audit(
    claim: ExtractedClaim,
    *,
    gemini_bin: str,
    model: str,
    cache_dir: Path | None,
    timeout_s: float,
) -> ClaimVerdict:
    # Pass 1: BLIND back-translation across every statement chunk (no stated claim, docstring, or ID)
    try:
        chunk_summaries: list[str] = []
        chunks = claim.code_chunks or (claim.stripped_code,)
        for idx, chunk in enumerate(chunks, start=1):
            label = f" (part {idx} of {len(chunks)})" if len(chunks) > 1 else ""
            blind_prompt = (
                f"You are auditing a formal verification check function{label} WITHOUT seeing its title or intended claim.\n"
                "Read ONLY the Python code below and describe in 2-4 crisp sentences:\n"
                "1. What exact mathematical or structural property this code ACTUALLY enforces.\n"
                "2. Whether it proves semantics via SMT/Z3 or only checks syntax/regex/token presence.\n"
                "3. One concrete realistic bypass or omission that could still pass this code.\n"
                "Return plain text only.\n\n"
                f"```python\n{chunk}\n```\n"
            )
            chunk_summaries.append(
                _call_llm(blind_prompt, gemini_bin=gemini_bin, model=model, cache_dir=cache_dir, timeout_s=timeout_s)
            )
        back = "\n\n".join(
            f"[Part {i}] {s}" if len(chunk_summaries) > 1 else s for i, s in enumerate(chunk_summaries, start=1)
        )
        # Pass 2: Compare stated claim vs. blind back-translation
        compare_prompt = (
            "Compare a formal verifier's STATED CLAIM against a BLIND BACK-TRANSLATION of what the code actually enforces.\n"
            "Return ONLY a JSON object with keys:\n"
            '  "status": "CONFIRMED" | "DISPUTED" | "GAP",\n'
            '  "weakeningType": null or short snake_case string (e.g. "missing_bound", "regex_only", "missing_neg_case", "hardcoded_model", "none"),\n'
            '  "discrepancy": string (concise, empty if CONFIRMED),\n'
            '  "concreteGap": string (one realistic failure case not caught, or empty if CONFIRMED).\n'
            "Be calibrated: mark CONFIRMED if the core claim is genuinely enforced (even if helper bodies are outside this snippet), "
            "and mark DISPUTED only when the snippet materially weakens, hardcodes, or narrows the stated claim.\n\n"
            f"STATED CLAIM:\n{claim.stated_claim}\n\n"
            f"BLIND BACK-TRANSLATION:\n{back}\n"
        )
        comp_raw = _call_llm(compare_prompt, gemini_bin=gemini_bin, model=model, cache_dir=cache_dir, timeout_s=timeout_s)
        comp = _extract_json_obj(comp_raw)
        status = str(comp.get("status", "UNCHECKED")).upper()
        if status not in {"CONFIRMED", "DISPUTED", "GAP"}:
            status = "UNCHECKED"
        return ClaimVerdict(
            claim_id=claim.claim_id,
            function_name=claim.function_name,
            file=claim.file,
            line=claim.line,
            stated_claim=claim.stated_claim,
            status=status,
            weakening_type=comp.get("weakeningType"),
            back_translation=back[:800],
            discrepancy=str(comp.get("discrepancy", ""))[:500],
            concrete_gap=str(comp.get("concreteGap", ""))[:500],
            mode=f"llm:{model}",
        )
    except Exception as exc:
        return ClaimVerdict(
            claim_id=claim.claim_id,
            function_name=claim.function_name,
            file=claim.file,
            line=claim.line,
            stated_claim=claim.stated_claim,
            status="UNCHECKED",
            weakening_type=None,
            back_translation="",
            discrepancy=f"LLM audit failed: {exc}",
            concrete_gap="",
            mode=f"llm:{model}",
        )


def run_claimcheck(
    verifier_files: list[Path],
    *,
    repo_root: Path | None = None,
    use_llm: bool = False,
    gemini_bin: str = DEFAULT_GEMINI_BIN,
    model: str = DEFAULT_LLM_MODEL,
    cache_dir: Path | None = None,
    max_claims_per_file: int = 8,
    timeout_s: float = 45.0,
    workers: int = 4,
) -> dict[str, Any]:
    all_claims: list[ExtractedClaim] = []
    for vf in verifier_files:
        all_claims.extend(extract_claims(vf, repo_root=repo_root, max_claims=max_claims_per_file))

    if use_llm:
        verdicts_by_idx: dict[int, ClaimVerdict] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
            futs = {
                ex.submit(_llm_audit, c, gemini_bin=gemini_bin, model=model, cache_dir=cache_dir, timeout_s=timeout_s): idx
                for idx, c in enumerate(all_claims)
            }
            for fut in concurrent.futures.as_completed(futs):
                verdicts_by_idx[futs[fut]] = fut.result()
        verdicts = [verdicts_by_idx[i] for i in range(len(all_claims))]
    else:
        verdicts = [_offline_audit(c) for c in all_claims]

    counts = {
        "CONFIRMED": sum(1 for v in verdicts if v.status == "CONFIRMED"),
        "DISPUTED": sum(1 for v in verdicts if v.status == "DISPUTED"),
        "GAP": sum(1 for v in verdicts if v.status == "GAP"),
        "UNCHECKED": sum(1 for v in verdicts if v.status == "UNCHECKED"),
    }
    if not verdicts:
        status = "EMPTY"
    elif counts["DISPUTED"] == 0 and counts["GAP"] == 0 and counts["UNCHECKED"] == 0:
        status = "PASS"
    else:
        status = "REVIEW_REQUIRED"
    return {
        "mode": f"llm:{model}" if use_llm else "offline",
        "files": [str(f) for f in verifier_files],
        "counts": counts,
        "status": status,
        "verdicts": [asdict(v) for v in verdicts],
    }


def format_markdown(report: dict[str, Any]) -> str:
    c = report["counts"]
    lines = [
        "# ClaimCheck Blind Back-Translation Report",
        "",
        f"- **Mode:** `{report['mode']}` · **Status:** `{report['status']}`",
        f"- **Verdicts:** `CONFIRMED={c['CONFIRMED']}` · `DISPUTED={c['DISPUTED']}` · `GAP={c['GAP']}` · `UNCHECKED={c['UNCHECKED']}`",
        "",
        "| ID | Location | Status | Weakening | Discrepancy / Gap |",
        "| --- | --- | --- | --- | --- |",
    ]
    for v in report["verdicts"]:
        gap = (v["discrepancy"] or v["concrete_gap"] or "—").replace("|", "\\|")
        lines.append(
            f"| `{v['claim_id']}` | `{v['file']}:{v['line']}` | `{v['status']}` | `{v['weakening_type'] or '—'}` | {gap[:180]} |"
        )
    return "\n".join(lines) + "\n"


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2)
