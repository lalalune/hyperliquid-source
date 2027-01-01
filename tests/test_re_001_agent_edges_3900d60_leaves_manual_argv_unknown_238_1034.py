"""re-001-agent-edges-3900d60-leaves-manual-argv-unknown: an extra argument must refuse, not run the audit."""
import ast, sys, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-agent-edges-3900d60/leaves.py'
class RegressionTests(unittest.TestCase):
    def test_extra_argv_rejected(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        block = next(n for n in tree.body if isinstance(n, ast.If))
        calls = []
        ns = {"__name__": "__main__", "sys": sys, "Path": Path,
              "run": lambda root: calls.append(root)}
        argv = sys.argv
        sys.argv = ["leaves.py", "somedir", "--check"]
        try:
            with self.assertRaises(SystemExit) as ctx:
                exec(compile(ast.Module(body=[block], type_ignores=[]), "<main>", "exec"), ns)
            self.assertEqual(ctx.exception.code, 2)
            self.assertEqual(calls, [])
        finally:
            sys.argv = argv
if __name__ == "__main__":
    unittest.main()
