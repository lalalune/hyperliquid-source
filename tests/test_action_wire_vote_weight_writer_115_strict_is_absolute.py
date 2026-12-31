import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/action_wire_vote_weight_writer_115.py'
def _lit(n): return isinstance(n, ast.Constant)
def qualifying(n):
    if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == 'is_absolute' and not n.keywords):
        return False
    if True:
        return not n.args and not _lit(n.func.value)
    return len(n.args) >= 1 and not _lit(n.args[0])
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_is_absolute_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_is_absolute_strict']
    raise AssertionError('_is_absolute_strict helper not found')
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_is_absolute_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        from pathlib import Path
        self.assertTrue(self.check(Path("/tmp/x")))
        self.assertFalse(self.check(Path("rel/x")))
    def test_empty_refused_not_repo_root(self):
        from pathlib import Path
        self.assertFalse(Path("").is_absolute())  # old silent behaviour
        self.assertEqual(Path("/repo") / Path(""), Path("/repo"))
        with self.assertRaises(ValueError): self.check(Path(""))
        with self.assertRaises(ValueError): self.check(Path("."))
if __name__ == "__main__": unittest.main()
