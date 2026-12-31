import ast, tempfile, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_adjacent_key_last.py'
RECVS = ['out', 'packet']
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_is_symlink_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_is_symlink_strict']
    raise AssertionError('_is_symlink_strict helper not found')
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_qualifying_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == '_is_symlink_strict']
        bad = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
               and n.func.attr == 'is_symlink'
               and not any(a <= n.lineno <= b for a, b in spans)
               and ((isinstance(n.func.value, ast.Name) and n.func.value.id in RECVS)
                    or (isinstance(n.func.value, ast.Call) and isinstance(n.func.value.func, ast.Name) and n.func.value.func.id == 'Path'))]
        self.assertEqual(bad, [])
    def test_real_paths_delegate_identically(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp, "a.txt"); f.write_text("x")
            for p in (Path(tmp), f, Path(tmp, "missing")):
                self.assertEqual(self.check(p), p.is_symlink())
    def test_empty_refused_not_cwd(self):
        self.assertEqual(str(Path("")), ".")
        _ = Path("").is_symlink()
        with self.assertRaises(ValueError): self.check(Path(""))
        with self.assertRaises(ValueError): self.check(Path("."))
if __name__ == "__main__": unittest.main()
