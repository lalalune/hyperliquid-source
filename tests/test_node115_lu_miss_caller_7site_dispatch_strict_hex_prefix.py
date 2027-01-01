import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_miss_caller_7site_dispatch.py'

def load_helper():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_hex_digits":
            ns = {}
            exec(ast.get_source_segment(src, node), ns)
            return ns["_strict_hex_digits"]
    raise AssertionError("helper missing")

class StrictHexPrefixTest(unittest.TestCase):
    def test_no_hex_slice_two_outside_helper(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bad = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Call) \
                    and isinstance(n.value.func, ast.Name) and n.value.func.id == "hex":
                bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_negative_silently_corrupted_without_helper(self):
        self.assertEqual(hex(-1)[2:], "x1")

    def test_negative_raises_with_helper(self):
        digits = load_helper()
        with self.assertRaises(ValueError):
            digits(-1)

    def test_non_negative_unchanged(self):
        digits = load_helper()
        self.assertEqual(digits(0), "0")
        self.assertEqual(digits(0xABC), "abc")
        self.assertEqual(digits(0x63CD704), "63cd704")

if __name__ == "__main__":
    unittest.main()
