import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/re010_action_msgpack_number_identifier_115.py'
def _lit(n): return isinstance(n, ast.Constant) and isinstance(n.value, str)
def qualifying(n):
    return (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            and n.func.id == 'getattr' and not n.keywords
            and 2 <= len(n.args) <= 3 and not _lit(n.args[1]))
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_getattr_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_getattr_strict']
    raise AssertionError('_getattr_strict helper not found')
class Obj:
    alpha = 1
    beta = None
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_name_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_getattr_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        o = Obj()
        self.assertEqual(self.check(o, "alpha"), 1)
        self.assertEqual(self.check(o, "alpha", 9), 1)
        self.assertIsNone(self.check(o, "beta", 9))
        self.assertEqual(self.check(o, "missing", 9), 9)
        self.assertIsNone(self.check(o, "missing", None))
        with self.assertRaises(AttributeError): self.check(o, "missing")
        d = {"k": 2}
        self.assertEqual(self.check(d, "keys")(), d.keys())
    def test_empty_refused_not_silent_default(self):
        o = Obj()
        self.assertEqual(getattr(o, "", 9), 9)  # old silent behaviour
        with self.assertRaises(ValueError): self.check(o, "")
        with self.assertRaises(ValueError): self.check(o, "", 9)
        with self.assertRaises(ValueError): self.check(o, "", None)
if __name__ == "__main__": unittest.main()
