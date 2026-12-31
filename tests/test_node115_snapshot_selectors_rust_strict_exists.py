import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_snapshot_selectors_rust.py'
def _lit(n): return isinstance(n, ast.Constant)
def qualifying(n):
    if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == 'exists' and not n.keywords):
        return False
    if True:
        v = n.func.value
        if isinstance(v, ast.Attribute) and v.attr == 'path' and isinstance(v.value, ast.Name) and v.value.id == 'os':
            return False
        return not n.args and not _lit(n.func.value)
    return len(n.args) >= 1 and not _lit(n.args[0])
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_exists_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_exists_strict']
    raise AssertionError('_exists_strict helper not found')
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_exists_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        from pathlib import Path
        self.assertTrue(self.check(Path("/tmp")))
        self.assertFalse(self.check(Path("/tmp/no-such-dir-xyz-2300")))
    def test_empty_refused_not_current_directory(self):
        from pathlib import Path
        self.assertTrue(Path("").exists())  # old silent behaviour
        with self.assertRaises(ValueError): self.check(Path(""))
        with self.assertRaises(ValueError): self.check(Path("."))
if __name__ == "__main__": unittest.main()
