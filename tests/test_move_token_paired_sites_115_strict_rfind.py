import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/move_token_paired_sites_115.py'
def _lit(n): return isinstance(n, ast.Constant)
def qualifying(n):
    if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == 'rfind' and not n.keywords):
        return False
    if False:
        return not n.args and not _lit(n.func.value)
    return len(n.args) >= 1 and not _lit(n.args[0])
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_rfind_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_rfind_strict']
    raise AssertionError('_rfind_strict helper not found')
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_rfind_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        self.assertEqual(self.check(b"a.b.c", b"."), 3)
        self.assertEqual(self.check(b"abc", b"z"), -1)
        self.assertEqual(self.check(b"a.b.c", b".", 0, 3), 1)
        self.assertEqual(self.check("a/b", "/"), 1)
    def test_empty_refused_not_false_match(self):
        self.assertEqual(b"abc".rfind(b""), 3)  # old false-match behaviour
        with self.assertRaises(ValueError): self.check(b"abc", b"")
        with self.assertRaises(ValueError): self.check("abc", "")
if __name__ == "__main__": unittest.main()
