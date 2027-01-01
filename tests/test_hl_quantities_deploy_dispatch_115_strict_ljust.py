import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/hl_quantities_deploy_dispatch_115.py'

def load_helper():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_ljust":
            ns = {}
            exec(ast.get_source_segment(src, node), ns)
            return ns["_strict_ljust"]
    raise AssertionError("helper missing")

class StrictLjustTest(unittest.TestCase):
    def test_no_bare_ljust_outside_helper(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bad = []
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "_strict_ljust":
                continue
            for n in ast.walk(node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "ljust":
                    bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_over_width_silent_without_helper(self):
        self.assertEqual(b"123456789".ljust(8, b"\0"), b"123456789")

    def test_over_width_raises_with_helper(self):
        pad = load_helper()
        with self.assertRaises(ValueError):
            pad(b"123456789", 8, b"\0")

    def test_exact_and_short_unchanged(self):
        pad = load_helper()
        self.assertEqual(pad(b"12345678", 8, b"\0"), b"12345678")
        self.assertEqual(pad(b"abc", 8, b"\0"), b"abc\0\0\0\0\0")
        self.assertEqual(pad(b"", 4, b"x"), b"xxxx")

if __name__ == "__main__":
    unittest.main()
