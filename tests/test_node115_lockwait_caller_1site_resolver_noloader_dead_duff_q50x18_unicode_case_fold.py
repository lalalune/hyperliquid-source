"""Unicode case-fold tests for node115-lockwait-caller-1site-resolver-noloader-dead-duff-q50x18.

Bare str.lower() folds the Kelvin sign U+212A to ASCII 'k' (the only
non-ASCII character whose lower() is ASCII), so a register operand
spelled '%p\u212aru' silently canonicalises to the real register
'pkru' instead of failing strict validation. The tool routes its
register-operand lower() sites through _ascii_lower() (A-Z only).
Positive controls: ordinary ASCII register text behaves exactly like
bare lower(), including bytes input. Intentional wrong-case mutant /
corpus generators elsewhere in the tool are left bare on purpose.
"""
import ast, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py"
ELIGIBLE_FUNCS = {"canon", "base_reg", "expr_regs", "writes_reg",
                   "store_source_reg", "rela_map"}

def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    ns = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_ascii_lower":
            exec(compile(ast.Module(body=[node], type_ignores=[]), "<helper>", "exec"), ns)
    return ns["_ascii_lower"]

def bare_sites(tree):
    parents = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            parents[c] = n
    def enclosing(node):
        cur = parents.get(node)
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return cur.name
            cur = parents.get(cur)
        return None
    bad = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and n.func.attr == "lower" and not n.args and not n.keywords \
                and not isinstance(n.func.value, ast.Constant) \
                and enclosing(n) in ELIGIBLE_FUNCS:
            bad.append(n.lineno)
    return bad

class UnicodeCaseFoldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lower = staticmethod(load_helper())
        cls.source = TOOL.read_text(encoding="utf-8")
    def test_no_bare_register_sites_remain(self):
        self.assertEqual(bare_sites(ast.parse(self.source)), [])
    def test_kelvin_sign_not_folded(self):
        kelvin = "\u212a"
        self.assertEqual(kelvin.lower(), "k")
        self.assertEqual(self.lower("p" + kelvin + "ru"), "p" + kelvin + "ru")
        self.assertNotEqual(self.lower("p" + kelvin + "ru"), "pkru")
        self.assertEqual(("%p" + kelvin + "ru").lstrip("%").lower(), "pkru")
    def test_ascii_lower_unchanged(self):
        for text in ("", "rax", "%RAX", "R13D", "XMM0", "%pKRu", "mov %RDI,%RSI"):
            self.assertEqual(self.lower(text), text.lower(), repr(text))
    def test_bytes_input(self):
        self.assertEqual(self.lower(b"%RAX"), b"%rax")
        self.assertEqual(self.lower(b"PKRU"), b"pkru")

if __name__ == "__main__":
    unittest.main()
