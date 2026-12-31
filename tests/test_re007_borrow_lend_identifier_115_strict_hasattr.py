import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/re007_borrow_lend_identifier_115.py'
def _lit(n): return isinstance(n, ast.Constant) and isinstance(n.value, str)
def qualifying(n):
    return (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            and n.func.id == 'hasattr' and not n.keywords
            and len(n.args) == 2 and not _lit(n.args[1]))
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_hasattr_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_hasattr_strict']
    raise AssertionError('_hasattr_strict helper not found')
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_hasattr_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_hasattr_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        class C: field = 1
        self.assertTrue(self.check(C(), "field"))
        self.assertFalse(self.check(C(), "missing"))
    def test_empty_refused_not_false_absent(self):
        class C: pass
        self.assertFalse(hasattr(C(), ""))  # old silent behaviour
        with self.assertRaises(ValueError): self.check(C(), "")
if __name__ == "__main__": unittest.main()
