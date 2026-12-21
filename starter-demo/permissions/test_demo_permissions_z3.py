#!/usr/bin/env python3
"""Rule 6 negative-mutation & 2,048-case parity tests for demo_permissions_z3.py."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parent
DEMO = DEMO_DIR / "demo_permissions_z3.py"
HAS_Z3 = importlib.util.find_spec("z3") is not None

sys.path.insert(0, str(DEMO_DIR))
import demo_permissions_z3 as demo  # noqa: E402


class DemoPermissionsTests(unittest.TestCase):
    def _run(self, *flags: str) -> tuple[int, dict]:
        proc = subprocess.run([sys.executable, str(DEMO), "--json", *flags], capture_output=True, text=True, check=False)
        return proc.returncode, json.loads(proc.stdout)

    def test_no_z3_fixed_and_buggy(self) -> None:
        rc, d = self._run("--no-z3")
        self.assertEqual(rc, 0)
        self.assertEqual(d["verdict"], "UNSAT_RULE_HOLDS_IN_MODEL")
        rc, d = self._run("--no-z3", "--buggy")
        self.assertEqual(rc, 1)
        self.assertEqual(d["minimalCounterexampleIds"], [104])
        self.assertEqual(d["normalizedOutputIds"], [101])

    @unittest.skipUnless(HAS_Z3, "z3-solver not installed")
    def test_z3_and_exhaustive_parity(self) -> None:
        import z3

        rc, d = self._run("--require-z3")
        self.assertEqual(rc, 0)
        self.assertEqual(d["verdict"], "UNSAT_RULE_HOLDS_IN_MODEL")
        rc, d = self._run("--require-z3", "--buggy")
        self.assertEqual(rc, 1)
        self.assertEqual(d["minimalCounterexampleIds"], [104])
        self.assertTrue(d["witnessConfirmedAgainstPython"])

        for buggy in (False, True):
            req_vars = {pid: z3.Bool(f"p_{pid}") for pid in demo.KEY_IDS}
            sym_out = demo._apply_symbolic_rules(z3, req_vars, buggy=buggy)
            for mask in range(1 << len(demo.KEY_IDS)):
                subs = [(req_vars[demo.KEY_IDS[i]], z3.BoolVal(bool((mask >> i) & 1))) for i in range(len(demo.KEY_IDS))]
                req_set = {demo.KEY_IDS[i] for i in range(len(demo.KEY_IDS)) if (mask >> i) & 1}
                py_out = demo.normalize_python(req_set, buggy=buggy)
                z3_out = {pid for pid in demo.KEY_IDS if z3.is_true(z3.simplify(z3.substitute(sym_out[pid], subs)))}
                self.assertEqual(z3_out, py_out)


if __name__ == "__main__":
    unittest.main()
