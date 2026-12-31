import ast, tempfile, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/foundation_fde_band3a_census.py'
RECVS = ['packet']
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_rglob_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_rglob_strict']
    raise AssertionError('_rglob_strict helper not found')
class StrictRglobTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_qualifying_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body if isinstance(f, ast.FunctionDef) and f.name == '_rglob_strict']
        bad = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
               and n.func.attr == 'rglob' and isinstance(n.func.value, ast.Name) and n.func.value.id in RECVS
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_real_dir_delegates_identically(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.txt").write_text("x"); Path(tmp, "b.txt").write_text("y")
            self.assertEqual(sorted(p.name for p in self.check(Path(tmp), '*')), ["a.txt", "b.txt"])
            self.assertEqual(sorted(p.name for p in self.check(Path(tmp), '*')), sorted(p.name for p in Path(tmp).rglob('*')))
    def test_empty_refused_not_cwd_listing(self):
        self.assertEqual(str(Path("")), ".")  # old collapsed behaviour
        self.assertTrue(list(Path("").rglob("*")) is not None)
        with self.assertRaises(ValueError): self.check(Path(""), "*")
        with self.assertRaises(ValueError): self.check(Path("."), "*")
if __name__ == "__main__": unittest.main()
