import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/re11_storage_account_extcodecopy115.py'
def _lit(n): return isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes))
def qualifying(n):
    return (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == 'find' and not n.keywords
            and 1 <= len(n.args) <= 3 and not _lit(n.args[0]))
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_find_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_find_strict']
    raise AssertionError('_find_strict helper not found')
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_needle_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_find_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        self.assertEqual(self.check("abcabc", "bc"), 1)
        self.assertEqual(self.check("abcabc", "bc", 2), 4)
        self.assertEqual(self.check("abcabc", "bc", 0, 2), -1)
        self.assertEqual(self.check("abc", "zz"), -1)
        self.assertEqual(self.check(b"abcabc", b"bc"), 1)
        self.assertEqual(self.check(b"abc", b"zz"), -1)
    def test_empty_refused_not_false_match(self):
        self.assertEqual("abc".find(""), 0)  # old silent behaviour
        self.assertEqual(b"abc".find(b""), 0)
        with self.assertRaises(ValueError): self.check("abc", "")
        with self.assertRaises(ValueError): self.check("abc", "", 1)
        with self.assertRaises(ValueError): self.check(b"abc", b"")
if __name__ == "__main__": unittest.main()
