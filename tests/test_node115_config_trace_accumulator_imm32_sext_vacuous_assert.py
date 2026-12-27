"""Guard for the vacuous-assert fix in tools/test_node115_config_trace_accumulator_imm32_sext.py.

Bare `assert` statements are stripped under `python -O`, so the
helper check passed vacuously there. The helper now raises
AssertionError explicitly, which -O cannot strip.
"""
import ast, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "test_node115_config_trace_accumulator_imm32_sext.py"

class Guard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_no_bare_assert_statements(self):
        self.assertEqual([n.lineno for n in ast.walk(self.tree)
                          if isinstance(n, ast.Assert)], [])
    def test_explicit_raise_present(self):
        self.assertIn("raise AssertionError", self.source)
    def test_assert_is_stripped_under_dash_O(self):
        # Positive control for the defect: -O removes the check...
        ns = {}
        exec(compile("assert False, 'boom'", "<t>", "exec", dont_inherit=True,
                     flags=0), ns) if False else None
        import subprocess, sys
        r = subprocess.run([sys.executable, "-O", "-c",
                            "assert False, 'boom'; print('passed')"],
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "passed"))
        # ...while an explicit raise still fails under -O.
        r = subprocess.run([sys.executable, "-O", "-c",
                            "raise AssertionError('boom')"],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)

if __name__ == "__main__":
    unittest.main()
