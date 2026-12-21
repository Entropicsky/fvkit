#!/usr/bin/env python3
"""Tests for fvkit modules and starter demos (zero external network calls)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fvkit import claimcheck, mutate, protocol_trace, router, scrub_audit, trust_ledger  # noqa: E402
from importlib import import_module  # noqa: E402


class FvkitUnitTests(unittest.TestCase):
    def test_router_classifies_all_tiers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "style.css").write_text(".a { color: red; }\n")
            (p / "math_leaf.ts").write_text(
                "export function clampFee(total: number, fee: number): number {\n"
                + "\n".join(f"  const c{i} = total >= {i} ? 0 : fee;" for i in range(12))
                + "\n  return total >= 50 ? 0 : fee;\n}\n"
            )
            (p / "worker_lease.ts").write_text(
                "export async function runJob() {\n"
                "  await db.lock();\n  // lease heartbeat retry backoff idempotent\n"
                "  return claim_version;\n}\n"
            )
            (p / "auth_controller.ts").write_text(
                "import { prisma } from './db';\n"
                "export async function checkRole(role: string, tenant: string, policy: string) {\n"
                "  if (role === 'admin' && tenant && policy) return await prisma.permission.findFirst();\n"
                "  return null;\n}\n"
            )
            rep = router.route_path(p)
            by_name = {d["path"]: d["tier"] for d in rep["decisions"]}
            self.assertEqual(by_name["style.css"], "skip-standard-tests")
            self.assertEqual(by_name["math_leaf.ts"], "tier3-inplace-prover")
            self.assertEqual(by_name["worker_lease.ts"], "tier2-protocol-model")
            self.assertEqual(by_name["auth_controller.ts"], "tier1-logic-xray")

    def test_trust_ledger_flags_missing_and_stray(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            fdir = repo / "formal" / "sample"
            fdir.mkdir(parents=True)
            (fdir / "verify_sample.py").write_text(
                "import z3\n"
                "ALLOWLIST = {'src/missing.ts': {'note': 'temp'}}\n"
                "def check(repo_root):\n"
                "    p = repo_root / 'a.ts'\n"
                "    try:\n"
                "        return p.read_text()\n"
                "    except Exception:\n"
                "        pass\n"
            )
            rep = trust_ledger.audit_formal_dir(repo / "formal", repo_root=repo)
            self.assertEqual(rep["status"], "NEEDS_REVIEW")
            sevs = {f["severity"] for f in rep["findings"]}
            self.assertIn("MISSING", sevs)
            self.assertIn("STRAY", sevs)
            self.assertIn("ASSUMPTION", sevs)

    def test_mutate_distinguishes_killed_survived_unviable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text(
                "def check_val(x):\n"
                "    if x >= 10:\n"
                "        return True\n"
                "    if x == 999:\n"
                "        return False\n"
                "    return False\n"
            )
            verifier = repo / "verify.py"
            verifier.write_text(
                "import sys\nfrom pathlib import Path\n"
                "txt = (Path(sys.argv[1]) / 'app.py').read_text()\n"
                "if 'x >= 10:' not in txt:\n"
                "    sys.exit(1)\n"
                "sys.exit(0)\n"
            )
            rep = mutate.run_mutation_audit(
                repo,
                ["app.py"],
                f"{sys.executable} {verifier} {{repo_root}}",
                max_mutants=10,
                workers=2,
            )
            self.assertEqual(rep["status"], "GAPS_FOUND")
            self.assertEqual(rep["summary"]["killed"], 1)
            self.assertEqual(rep["summary"]["survived"], 1)
            self.assertEqual(rep["summary"]["mutationScorePct"], 50.0)

    def test_claimcheck_offline_flags_regex_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vp = Path(td) / "verify_demo.py"
            vp.write_text(
                "import re\n"
                "def verify_auth_01(repo_root):\n"
                '    """Proves role matrix cannot escalate."""\n'
                "    txt = (repo_root / 'a.ts').read_text()\n"
                "    return bool(re.search('admin', txt) and len(txt) > 10 and 'role' in txt and 'check' in txt)\n"
            )
            rep = claimcheck.run_claimcheck([vp], use_llm=False)
            self.assertEqual(rep["counts"]["DISPUTED"], 1)
            self.assertEqual(rep["verdicts"][0]["weakening_type"], "regex_only_check")

    def test_protocol_demo_catches_race_and_verifies_fix_plus_replay(self) -> None:
        sys.path.insert(0, str(ROOT / "starter-demo" / "concurrency"))
        mod = import_module("demo_lease_protocol")
        buggy = mod.build_model(fixed=False)
        res_bug = protocol_trace.check_protocol(buggy, max_states=10_000)
        self.assertEqual(res_bug.status, "COUNTEREXAMPLE")
        self.assertEqual(res_bug.violated_invariant, "AtMostOneCommit")

        fixed = mod.build_model(fixed=True)
        res_fix = protocol_trace.check_protocol(fixed, max_states=10_000)
        self.assertEqual(res_fix.status, "PASS")

        # Trace replay verifies recorded normal run against fixed model
        valid_trace = [
            {"action": "Init", "state": fixed.init_states[0]},
            {
                "action": "W1.Claim(tok=1)",
                "state": dict(fixed.init_states[0], db_owner="W1", db_token=1, w1="holding", w1_token=1),
            },
        ]
        rep = protocol_trace.replay_traces(fixed, [valid_trace])
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["replayed"], 1)

        with tempfile.TemporaryDirectory() as td:
            tla_p, cfg_p = protocol_trace.export_tla(fixed, Path(td))
            self.assertTrue(tla_p.is_file())
            self.assertTrue(cfg_p.is_file())

    def test_scrub_audit_catches_secret_and_passes_clean(self) -> None:
        fake_path = "/" + "Users" + "/alice/secret"
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "clean.txt").write_text("Hello world\n")
            self.assertEqual(scrub_audit.scan_directory(d)["status"], "PASS")
            (d / "leak.txt").write_text(f"path={fake_path}\ntoken={fake_aws}\n")
            rep = scrub_audit.scan_directory(d)
            self.assertEqual(rep["status"], "FAIL")
            rules = {f["rule"] for f in rep["findings"]}
            self.assertIn("macos_user_path", rules)
            self.assertIn("aws_access_key", rules)
            aws_ex = next(f["excerpt"] for f in rep["findings"] if f["rule"] == "aws_access_key")
            self.assertNotIn(fake_aws, aws_ex)

    def test_mutate_skips_csharp_generics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cs = Path(td) / "Sample.cs"
            cs.write_text(
                "var payerId = connection.QuerySingleOrDefault<int?>(sql);\n"
                "var settings = reader.Read<Models.TaxConfig>().FirstOrDefault();\n"
                "if (margin >= 1) { margin = 0; }\n"
            )
            sites = mutate.generate_mutants(cs, "Sample.cs")
            self.assertEqual(len(sites), 1)
            self.assertIn("margin >= 1", sites[0].before)

    def test_trust_ledger_aggregates_sibling_z3_modules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            fdir = repo / "formal" / "plans"
            fdir.mkdir(parents=True)
            (fdir / "verify_plans.py").write_text("def check(repo_root): return (repo_root / 'a.cs').read_text()\n")
            (fdir / "verify_plans_z3.py").write_text("import z3\n# non-vacuity antecedent check\ns = z3.Optimize()\n")
            rep = trust_ledger.audit_formal_dir(repo / "formal", repo_root=repo)
            dom = rep["domains"][0]
            self.assertTrue(dom["uses_z3"])
            self.assertTrue(dom["has_non_vacuity_check"])
            self.assertTrue(dom["has_z3_optimize"])
            self.assertEqual(dom["evidence_bucket"], "PROVEN")

    def test_claimcheck_skips_helper_and_no_hardcoded_user_path(self) -> None:
        src_text = (ROOT / "fvkit" / "claimcheck.py").read_text(encoding="utf-8")
        self.assertNotIn("/" + "Users" + "/", src_text)
        with tempfile.TemporaryDirectory() as td:
            vp = Path(td) / "verify_demo.py"
            vp.write_text(
                "def check_z3_sanity(z3, solver, check_id, reason):\n"
                "    return None if solver.check() == z3.sat else 'fail ' + reason + ' ' * 40\n"
                "def verify_auth_01(repo_root):\n"
                '    """Proves guard holds."""\n'
                "    return (repo_root / 'a.ts').read_text() and check_z3_sanity(None, None, 'AUTH-01', 'ok') and True\n"
            )
            claims = claimcheck.extract_claims(vp)
            names = [c.function_name for c in claims]
            self.assertNotIn("check_z3_sanity", names)
            self.assertIn("verify_auth_01", names)

    def test_empty_discovery_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td) / "empty"
            empty.mkdir()
            self.assertEqual(trust_ledger.audit_formal_dir(empty)["status"], "EMPTY")
            vp = Path(td) / "no_checks.py"
            vp.write_text("x = 1\n")
            self.assertEqual(claimcheck.run_claimcheck([vp], use_llm=False)["status"], "EMPTY")

    def test_mutate_string_glob_does_not_suppress_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ts = Path(td) / "glob.ts"
            ts.write_text('const pat = "src/*";\nif (count >= 3) { return true; }\n')
            sites = mutate.generate_mutants(ts, "glob.ts")
            self.assertEqual(len(sites), 1)
            self.assertIn("count >= 3", sites[0].before)

    def test_export_tla_preserves_explicit_vars(self) -> None:
        model = protocol_trace.ProtocolModel(
            name="ExplicitVars",
            init_states=[],
            next_actions=lambda s: [],
            invariants={"Inv": lambda s: None},
            tla_vars=["owner", "token"],
        )
        with tempfile.TemporaryDirectory() as td:
            tla_p, _ = protocol_trace.export_tla(model, Path(td))
            self.assertIn("VARIABLES owner, token", tla_p.read_text(encoding="utf-8"))

    def test_permissions_demo_cli_no_z3(self) -> None:
        demo = ROOT / "starter-demo" / "permissions" / "demo_permissions_z3.py"
        ok = subprocess.run([sys.executable, str(demo), "--no-z3", "--json"], capture_output=True, text=True, check=False)
        self.assertEqual(ok.returncode, 0)
        self.assertEqual(json.loads(ok.stdout)["verdict"], "UNSAT_RULE_HOLDS_IN_MODEL")
        bug = subprocess.run([sys.executable, str(demo), "--no-z3", "--buggy", "--json"], capture_output=True, text=True, check=False)
        self.assertEqual(bug.returncode, 1)
        self.assertEqual(json.loads(bug.stdout)["minimalCounterexampleIds"], [104])

    def test_claimcheck_strips_claim_kwargs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vp = Path(td) / "verify_blind.py"
            vp.write_text(
                "def verify_auth_01(repo_root):\n"
                "    return dict(id='AUTH-01', title='SECRET_CLAIM_LEAK', ok=(repo_root / 'a.ts').read_text() != '')\n"
            )
            claims = claimcheck.extract_claims(vp)
            self.assertEqual(len(claims), 1)
            self.assertNotIn("SECRET_CLAIM_LEAK", claims[0].stripped_code)
            self.assertIn("<REDACTED_CLAIM>", claims[0].stripped_code)

    def test_mutate_focus_fn_python_ts_and_missing_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            py = Path(td) / "mod.py"
            py.write_text(
                "def skip_me(a):\n"
                "    return a >= 1\n\n"
                "def target_fn(b):\n"
                "    return b >= 5\n"
            )
            sites = mutate.generate_mutants(py, "mod.py", focus_fns=["target_fn"])
            self.assertEqual(len(sites), 1)
            self.assertIn("b >= 5", sites[0].before)
            with self.assertRaises(ValueError):
                mutate.generate_mutants(py, "mod.py", focus_fns=["does_not_exist"])

            ts = Path(td) / "mod.ts"
            ts.write_text(
                "export function other(x: number) {\n"
                "  return x >= 1;\n"
                "}\n"
                "export function guard(y: number) {\n"
                "  if (y === 0) return false;\n"
                "  return true;\n"
                "}\n"
            )
            ts_sites = mutate.generate_mutants(ts, "mod.ts", focus_fns=["guard"])
            self.assertEqual(len(ts_sites), 1)
            self.assertIn("y === 0", ts_sites[0].before)

    def test_claimcheck_chunks_large_function_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vp = Path(td) / "verify_big.py"
            # Use string assignments so unparsed AST retains full size cleanly.
            stmts = "\n".join(f"    v{i} = '{'a' * 180}_{i}'" for i in range(45))
            vp.write_text(f"def verify_big_01(repo_root):\n{stmts}\n    return v0 != v1\n")
            claims = claimcheck.extract_claims(vp)
            self.assertEqual(len(claims), 1)
            self.assertGreaterEqual(len(claims[0].code_chunks), 2)
            self.assertIn("return v0 != v1", claims[0].code_chunks[-1])


if __name__ == "__main__":
    unittest.main()
