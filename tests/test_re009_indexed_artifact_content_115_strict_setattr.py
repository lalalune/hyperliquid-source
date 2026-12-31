import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/re009_indexed_artifact_content_115.py'
def _lit(n): return isinstance(n, ast.Constant) and isinstance(n.value, str)
def qualifying(n):
    return (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            and n.func.id == 'setattr' and not n.keywords
            and len(n.args) == 3 and not _lit(n.args[1]))
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_setattr_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_setattr_strict']
    raise AssertionError('_setattr_strict helper not found')
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_setattr_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_setattr_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        class C: pass
        c = C()
        self.assertIsNone(self.check(c, "field", 7))
        self.assertEqual(c.field, 7)
        self.check(c, "field", 8)
        self.assertEqual(c.field, 8)
        with self.assertRaises(TypeError): self.check(c, None, 1)
    def test_empty_refused_not_silent(self):
        class C: pass
        c = C(); setattr(c, "", 42)  # old silent behaviour
        self.assertEqual(c.__dict__[""], 42)
        with self.assertRaises(ValueError): self.check(C(), "", 42)
if __name__ == "__main__": unittest.main()
