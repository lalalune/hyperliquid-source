"""ASCII predicate strictness tests for action-wire-variant-dispatch-crosswalk-115.

str.isdigit/isdecimal/isnumeric/isalnum/isidentifier are Unicode-aware:
Arabic-Indic digits and superscripts pass isdigit(), and accented
letters pass isalnum()/isidentifier(), so non-ASCII tokens silently
validated as ASCII evidence. The tool now guards every eligible site
with isascii(). Positive controls: ordinary ASCII tokens behave
exactly as before.
"""
import ast, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "action_wire_variant_dispatch_crosswalk_115.py"
PREDICATES = {"isdigit", "isdecimal", "isnumeric", "isalnum", "isidentifier"}

def simple_receiver(node):
    if isinstance(node, ast.Constant):
        return False
    for n in ast.walk(node):
        if isinstance(n, (ast.Call, ast.BoolOp, ast.IfExp, ast.Lambda,
                          ast.Yield, ast.YieldFrom, ast.Await, ast.NamedExpr)):
            return False
    return isinstance(node, (ast.Name, ast.Attribute, ast.Subscript))

def unguarded_sites(source):
    tree = ast.parse(source)
    parents = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            parents[c] = n
    bad = []
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)):
            continue
        if n.func.attr not in PREDICATES or n.args or n.keywords:
            continue
        if not simple_receiver(n.func.value):
            continue
        recv_seg = ast.get_source_segment(source, n.func.value)
        p = parents.get(n)
        guarded = False
        if isinstance(p, ast.BoolOp) and isinstance(p.op, ast.And):
            for v in p.values:
                if (isinstance(v, ast.Call)
                        and isinstance(v.func, ast.Attribute)
                        and v.func.attr == "isascii"
                        and ast.get_source_segment(source, v.func.value) == recv_seg):
                    guarded = True
        if not guarded:
            bad.append(ast.get_source_segment(source, n))
    return bad

class AsciiPredicateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")

    def test_no_unguarded_eligible_sites_remain(self):
        self.assertEqual(unguarded_sites(self.source), [])
        self.assertIn(".isascii()", self.source)

    def test_unicode_tokens_no_longer_pass(self):
        arabic_three = "\u0663"
        self.assertTrue(arabic_three.isdigit())
        self.assertFalse(arabic_three.isascii() and arabic_three.isdigit())
        superscript_two = "\u00b2"
        self.assertTrue(superscript_two.isdigit())
        self.assertFalse(superscript_two.isascii()
                         and superscript_two.isdigit())
        cafe = "caf\u00e9"
        self.assertTrue(cafe.isalnum())
        self.assertFalse(cafe.isascii() and cafe.isalnum())
        self.assertTrue(cafe.isidentifier())
        self.assertFalse(cafe.isascii() and cafe.isidentifier())

    def test_ascii_positive_controls_unchanged(self):
        self.assertTrue("123".isascii() and "123".isdigit())
        self.assertTrue("pkru1".isascii() and "pkru1".isalnum())
        self.assertTrue("pkru_1".isascii() and "pkru_1".isidentifier())
        self.assertFalse("".isascii() and "".isdigit())
        self.assertFalse("12a".isascii() and "12a".isdigit())
        self.assertTrue(b"123".isascii() and b"123".isdigit())

if __name__ == "__main__":
    unittest.main()
