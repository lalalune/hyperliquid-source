"""Tests for strict-subprocess-timeout in tools/node115_lu_bintableinit_caller_strinsert_18rsp_2sites.py.

The tool drives external programs (objdump/readelf/rustc/git/gpg and
similar) with ``subprocess.run(...)`` but 1 call(s) passed no
``timeout=``, so a hung or prompt-waiting external tool (a gpg/git
credential prompt, readelf wedged on a crafted binary) blocks the
verifier forever with no diagnostic instead of failing. The fix bounds
every such call with ``timeout=600`` -- far above any legitimate
objdump/readelf/rustc run in these tools, so successful runs are
byte-identical (positive controls below) -- and a wedged tool now
raises ``subprocess.TimeoutExpired``. Source is checked by AST so
module-level setup is not run.
"""
import ast
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_strinsert_18rsp_2sites.py'
SITES = 1
BOUNDED = 1


class StrictSubprocessTimeoutTest(unittest.TestCase):
    def test_every_run_call_is_bounded(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bounded = 0
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "run"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "subprocess"):
                kws = {k.arg for k in node.keywords}
                self.assertTrue("timeout" in kws or None in kws,
                                "unbounded subprocess.run at line %d"
                                % node.lineno)
                if "timeout" in kws:
                    bounded += 1
        self.assertEqual(bounded, BOUNDED)
        self.assertGreaterEqual(SITES, 1)

    def test_fast_command_positive_control(self):
        out = subprocess.run(
            [sys.executable, "-c", "print('ok')"],
            capture_output=True, text=True, check=True, timeout=600)
        self.assertEqual(out.stdout.strip(), "ok")
        self.assertEqual(out.returncode, 0)

    def test_wedged_command_now_refused(self):
        # Same call shape the tool uses, with a short bound to prove the
        # mechanism: without timeout= this waits forever; with it, the
        # wait is refused loudly instead of hanging the verifier.
        with self.assertRaises(subprocess.TimeoutExpired):
            subprocess.run(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                capture_output=True, text=True, check=True, timeout=1)


if __name__ == "__main__":
    unittest.main()
