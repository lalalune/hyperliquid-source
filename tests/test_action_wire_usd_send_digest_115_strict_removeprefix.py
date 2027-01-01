import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/action_wire_usd_send_digest_115.py'

def load_helpers():
    src = TOOL.read_text(encoding="utf-8")
    ns = {}
    for node in ast.parse(src).body:
        if isinstance(node, ast.FunctionDef) and node.name in ("_strict_removeprefix", "_strict_removesuffix"):
            exec(ast.get_source_segment(src, node), ns)
    return ns

class StrictRemoveprefixTest(unittest.TestCase):
    def test_no_bare_affix_strip_outside_helpers(self):
        bad = []
        for node in ast.parse(TOOL.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.FunctionDef) and node.name in ("_strict_removeprefix", "_strict_removesuffix"):
                continue
            for n in ast.walk(node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("removeprefix", "removesuffix"):
                    bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_missing_affix_silent_without_helper(self):
        self.assertEqual("abcd".removeprefix("0x"), "abcd")
        self.assertEqual("401000".removesuffix(":"), "401000")

    def test_missing_affix_raises_with_helper(self):
        ns = load_helpers()
        with self.assertRaises(ValueError):
            ns["_strict_removeprefix"]("abcd", "0x")
        with self.assertRaises(ValueError):
            ns["_strict_removesuffix"]("401000", ":")
        with self.assertRaises(ValueError):
            ns["_strict_removeprefix"]("0Xabcd", "0x")

    def test_canonical_tokens_unchanged(self):
        ns = load_helpers()
        self.assertEqual(ns["_strict_removeprefix"]("0xabcd", "0x"), "abcd")
        self.assertEqual(ns["_strict_removesuffix"]("401000:", ":"), "401000")

if __name__ == "__main__":
    unittest.main()
