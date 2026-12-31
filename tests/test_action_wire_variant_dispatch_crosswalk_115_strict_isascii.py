import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/action_wire_variant_dispatch_crosswalk_115.py'
def _lit(n): return isinstance(n, ast.Constant)
def qualifying(n):
    if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr == 'isascii' and not n.keywords):
        return False
    if True:
        return not n.args and not _lit(n.func.value)
    return len(n.args) == 1 and not _lit(n.args[0])
def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == '_isascii_strict':
            ns = {}; exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), ns)
            return ns['_isascii_strict']
    raise AssertionError('_isascii_strict helper not found')
class StrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.check = staticmethod(load_helper())
    def test_no_bare_computed_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        spans = [(f.lineno, f.end_lineno) for f in tree.body
                 if isinstance(f, ast.FunctionDef) and f.name == '_isascii_strict']
        bad = [n for n in ast.walk(tree) if qualifying(n)
               and not any(a <= n.lineno <= b for a, b in spans)]
        self.assertEqual(bad, [])
    def test_nonempty_delegates_identically(self):
        self.assertTrue(self.check("abc123"))
        self.assertFalse(self.check("caf\u00e9"))
        self.assertTrue(self.check(b"abc"))
        self.assertFalse(self.check(b"\xff"))
    def test_empty_refused_not_vacuous_pass(self):
        self.assertTrue("".isascii())  # old vacuous behaviour
        self.assertTrue(b"".isascii())
        with self.assertRaises(ValueError): self.check("")
        with self.assertRaises(ValueError): self.check(b"")
if __name__ == "__main__": unittest.main()
