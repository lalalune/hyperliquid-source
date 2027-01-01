"""re-001-foundation-discard-2b2b3f0-replay-discard-argparse-abbreviation: inexact/unknown argument must refuse, not run."""
import argparse, ast, builtins, json, sys, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-foundation-discard-2b2b3f0/replay_discard.py'
class _Stub:
    def __getattr__(self, name): raise AssertionError("reached past argv parsing: " + name)
    def __call__(self, *a, **k): raise AssertionError("reached past argv parsing")
    def __truediv__(self, other): raise AssertionError("reached past argv parsing")
def _extract():
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    ns = {"sys": sys, "json": json, "Path": Path, "argparse": argparse}
    for node in ast.walk(fn):
        if isinstance(node, ast.Name) and node.id not in ns and not hasattr(builtins, node.id):
            ns[node.id] = _Stub()
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "<fn>", "exec"), ns)
    return ns["main"]
class RegressionTests(unittest.TestCase):
    def test_inexact_argv_rejected(self):
        argv = sys.argv
        sys.argv = ['replay_discard.py', 'a', 'b', '--def', 'x', '--result', 'y']
        try:
            with self.assertRaises(SystemExit) as ctx:
                _extract()()
            self.assertEqual(ctx.exception.code, 2)
        finally:
            sys.argv = argv
if __name__ == "__main__":
    unittest.main()
