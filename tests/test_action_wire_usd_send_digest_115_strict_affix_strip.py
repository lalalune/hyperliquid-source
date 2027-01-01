import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/action_wire_usd_send_digest_115.py'

def load_helpers():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    ns = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in ("_strict_removeprefix", "_strict_removesuffix"):
            exec(ast.get_source_segment(src, node), ns)
    return ns["_strict_removeprefix"], ns["_strict_removesuffix"]

class StrictAffixStripTest(unittest.TestCase):
    def test_no_bare_affix_strip_outside_helpers(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bad = []
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name in ("_strict_removeprefix", "_strict_removesuffix"):
                continue
            for n in ast.walk(node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("removeprefix", "removesuffix"):
                    bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_bare_spelling_silent_without_helper(self):
        self.assertEqual("abcd".removeprefix("0x"), "abcd")
        self.assertEqual("abcd".removesuffix(":"), "abcd")

    def test_missing_affix_raises_with_helper(self):
        strip_prefix, strip_suffix = load_helpers()
        with self.assertRaises(ValueError):
            strip_prefix("abcd", "0x")
        with self.assertRaises(ValueError):
            strip_suffix("abcd", ":")

    def test_declared_affix_unchanged(self):
        strip_prefix, strip_suffix = load_helpers()
        self.assertEqual(strip_prefix("0xabcd", "0x"), "abcd")
        self.assertEqual(strip_suffix("abcd:", ":"), "abcd")

if __name__ == "__main__":
    unittest.main()
