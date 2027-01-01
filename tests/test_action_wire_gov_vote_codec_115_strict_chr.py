import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/action_wire_gov_vote_codec_115.py'

def load_helper():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_chr":
            ns = {}
            exec(ast.get_source_segment(src, node), ns)
            return ns["_strict_chr"]
    raise AssertionError("helper missing")

class StrictChrTest(unittest.TestCase):
    def test_no_bare_chr_outside_helper(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bad = []
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "_strict_chr":
                continue
            for n in ast.walk(node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "chr":
                    bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_control_character_silent_without_helper(self):
        self.assertEqual(chr(9), "\t")
        self.assertEqual(chr(10), "\n")

    def test_control_and_non_ascii_raise_with_helper(self):
        strict = load_helper()
        for code in (0, 9, 10, 13, 0x7F, 0x80, -1):
            with self.assertRaises(ValueError):
                strict(code)

    def test_printable_ascii_unchanged(self):
        strict = load_helper()
        self.assertEqual(strict(0x20), " ")
        self.assertEqual(strict(ord("a")), "a")
        self.assertEqual(strict(0x7E), "~")

if __name__ == "__main__":
    unittest.main()
