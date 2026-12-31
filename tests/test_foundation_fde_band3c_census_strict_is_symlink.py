import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/foundation_fde_band3c_census.py'
def _lit(n): return isinstance(n, ast.Constant)
def qualifying(n):
    if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == 'is_symlink' and not n.keywords):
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
        if isinstance(node, ast.FunctionDef) and node.name == '_is_symlink_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_is_symlink_strict']
    raise AssertionError('_is_symlink_strict helper not found')
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_is_symlink_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        from pathlib import Path
        self.assertFalse(self.check(Path("/tmp")))
        self.assertFalse(self.check(Path("/tmp/no-such-link-xyz-2330")))
    def test_empty_refused_not_current_directory(self):
        from pathlib import Path
        self.assertFalse(Path("").is_symlink())  # old silent behaviour
        self.assertTrue(Path("").is_dir())
        with self.assertRaises(ValueError): self.check(Path(""))
        with self.assertRaises(ValueError): self.check(Path("."))
if __name__ == "__main__": unittest.main()
