import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_bintableinit_caller_strinsert_18rsp_2sites.py'
def _lit(n): return isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes))
def qualifying(n):
    return (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == 'setdefault' and not n.keywords
            and 1 <= len(n.args) <= 2 and not _lit(n.args[0]))
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_setdefault_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_setdefault_strict']
    raise AssertionError('_setdefault_strict' + " helper not found")
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_key_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_setdefault_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        d = {"a": 1}
        self.assertEqual(self.check(d, "a", 9), 1); self.assertEqual(d, {"a": 1})
        self.assertEqual(self.check(d, "b", 2), 2); self.assertEqual(d, {"a": 1, "b": 2})
        self.assertEqual(self.check(d, "c"), None); self.assertIn("c", d)
        self.assertEqual(self.check({0: "z"}, 0, "q"), "z")
        self.assertEqual(self.check({None: "n"}, None, "q"), "n")
        self.assertEqual(self.check({(1, 2): "t"}, (1, 2), "q"), "t")
        self.assertEqual(self.check({b"k": 2}, b"k", 9), 2)
    def test_empty_refused_not_silent_default(self):
        d0 = {"a": 1}; self.assertEqual(d0.setdefault("", 0), 0); self.assertEqual(d0, {"a": 1, "": 0})
        d = {"a": 1}
        with self.assertRaises(ValueError): self.check(d, "")
        with self.assertRaises(ValueError): self.check(d, "", 0)
        with self.assertRaises(ValueError): self.check({b"a": 1}, b"", 0)
        self.assertEqual(d, {"a": 1})
if __name__ == "__main__": unittest.main()
