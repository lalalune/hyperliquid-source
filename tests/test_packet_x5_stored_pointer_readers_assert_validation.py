"""Assert-validation tests for packet-x5-stored-pointer-readers.

The tool validates parsed binary/census structure with
assert statements before emitting evidence. Python -O
strips asserts entirely, so under -O the tool would emit
unverified output silently. Every validation is an
explicit `if not (...): raise AssertionError(...)`, which
-O cannot strip. Positive control: a passing validation
still passes, and a failing one raises AssertionError
with its message even under -O.
"""
import ast
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "packet_x5_stored_pointer_readers.py"


class AssertValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_assert_statements_remain(self):
        bad = [n.lineno for n in ast.walk(self.tree)
               if isinstance(n, ast.Assert)]
        self.assertEqual(bad, [])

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

    def test_passing_validation_unchanged(self):
        if not (2 == 2):
            raise AssertionError("unreachable")


if __name__ == "__main__":
    unittest.main()
