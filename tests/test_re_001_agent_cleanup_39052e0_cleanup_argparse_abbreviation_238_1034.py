"""re-001-agent-cleanup-39052e0-cleanup-argparse-abbreviation: abbreviated --write must refuse, not write evidence."""
import argparse, ast, json, sys, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-agent-cleanup-39052e0/cleanup.py'
FUNC = 'main'
class _Stub:
    def __getattr__(self, name): raise AssertionError("reached past argv parsing: " + name)
    def __call__(self, *a, **k): raise AssertionError("reached past argv parsing")
    def __truediv__(self, other): raise AssertionError("reached past argv parsing")
def _extract():
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == FUNC)
    ns = {"argparse": argparse, "Path": Path, "sys": sys, "json": json}
    for name in ("m", "trees", "require", "digest", "HERE", "ROOT", "Image", "capture",
                 "rebuild", "check", "analyse", "compare", "check_unwind", "run",
                 "cursors", "endpoints", "SHA", "START", "END", "SIZE", "CALLER"):
        ns[name] = _Stub()
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "<fn>", "exec"), ns)
    return ns[FUNC]
class RegressionTests(unittest.TestCase):
    def test_abbreviated_write_rejected(self):
        argv = sys.argv
        sys.argv = ["prog", "somedir", "--wri"]
        try:
            with self.assertRaises(SystemExit) as ctx:
                _extract()()
            self.assertEqual(ctx.exception.code, 2)
        finally:
            sys.argv = argv
if __name__ == "__main__":
    unittest.main()
