"""Assert-validation tests for writable-file-writer-writebufferedwithchecksum115.

The tool validates parsed structure with assert statements
before emitting evidence. Python -O strips asserts entirely,
so under -O the tool would emit unverified output silently.
Every one of the 64 validation site(s) is now an explicit
`if not (...): raise AssertionError(...)`, which -O cannot
strip. Positive controls: a passing validation still passes,
and a failing one raises AssertionError with its message even
under -O, while the pre-fix assert form is shown stripped.
"""
import ast
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "writable_file_writer_writebufferedwithchecksum115.py"
SITES = 64


class AssertValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.src)

    def test_no_assert_statements_remain(self):
        bad = [n.lineno for n in ast.walk(self.tree)
               if isinstance(n, ast.Assert)]
        self.assertEqual(bad, [])

    def test_every_site_is_explicit_raise(self):
        raises = [n for n in ast.walk(self.tree)
                  if isinstance(n, ast.Raise)
                  and isinstance(n.exc, ast.Call)
                  and isinstance(n.exc.func, ast.Name)
                  and n.exc.func.id == "AssertionError"]
        self.assertGreaterEqual(len(raises), SITES)

    def test_tool_compiles_under_optimize(self):
        compile(self.src, str(TOOL), "exec", optimize=2)

    def test_explicit_raise_survives_dash_o(self):
        code = ("if not (1 == 2):\n"
                "    raise AssertionError('mismatch')\n")
        r = subprocess.run([sys.executable, "-O", "-c", code],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("AssertionError: mismatch", r.stderr)
        # the pre-fix form is silently stripped under -O:
        r2 = subprocess.run(
            [sys.executable, "-O", "-c",
             "assert 1 == 2, 'mismatch'"],
            capture_output=True, text=True)
        self.assertEqual(r2.returncode, 0)

    def test_passing_validation_unchanged_positive_control(self):
        value = 41
        if not (value + 1 == 42):
            raise AssertionError("unreachable")
        r = subprocess.run(
            [sys.executable, "-O", "-c",
             "if not (2 == 2): raise AssertionError('x')\n"
             "print('ok')"],
            capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "ok")


if __name__ == "__main__":
    unittest.main()
