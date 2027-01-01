"""re-001-agent-approve-3be8990-register-manual-argv-unknown: an unknown/extra argument must refuse, not rewrite the census index."""
import ast, json, sys, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-agent-approve-3be8990/register.py'
class _Stub:
    def __getattr__(self, name): raise AssertionError("reached past argv parsing: " + name)
    def __call__(self, *a, **k): raise AssertionError("reached past argv parsing")
    def __truediv__(self, other): raise AssertionError("reached past argv parsing")
def _extract():
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    ns = {"sys": sys, "json": json, "Path": Path, "HERE": _Stub(), "ROOT": _Stub(),
          "register": _Stub(), "shard_registry": _Stub(), "shutil": _Stub(),
          "tempfile": _Stub(), "INDEX": "research/byte-windows.json",
          "SHARD": "research/byte-windows/x.json"}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "<fn>", "exec"), ns)
    return ns["main"]
class RegressionTests(unittest.TestCase):
    def test_unknown_argv_rejected(self):
        argv = sys.argv
        sys.argv = ["register.py", "--check"]
        try:
            with self.assertRaises(SystemExit) as ctx:
                _extract()()
            self.assertEqual(ctx.exception.code, 2)
        finally:
            sys.argv = argv
if __name__ == "__main__":
    unittest.main()
