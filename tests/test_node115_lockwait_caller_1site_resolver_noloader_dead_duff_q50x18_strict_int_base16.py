import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'

def load_helper():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_int_base16":
            ns = {}
            exec(ast.get_source_segment(src, node), ns)
            return ns["_strict_int_base16"]
    raise AssertionError("helper missing")

class StrictIntBase16Test(unittest.TestCase):
    def test_no_plain_int16_outside_helper(self):
        src = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(src)
        helper = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                      and n.name == "_strict_int_base16")
        inside = {id(n) for n in ast.walk(helper)}
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == "int"
                 and len(n.args) == 2 and isinstance(n.args[1], ast.Constant)
                 and n.args[1].value == 16 and id(n) not in inside]
        self.assertEqual(calls, [])

    def test_malformed_silent_without_helper(self):
        # plain int(x, 16) silently canonicalises all of these
        self.assertEqual(int(" ff ", 16), 255)
        self.assertEqual(int("+ff", 16), 255)
        self.assertEqual(int("-ff", 16), -255)
        self.assertEqual(int("f_f", 16), 255)
        self.assertEqual(int("-0x10", 16), -16)

    def test_malformed_raises_with_helper(self):
        parse = load_helper()
        for bad in (" ff ", "+ff", "-ff", "f_f", "-0x10", "", "0x", "0xg1", "ff\n"):
            with self.assertRaises(ValueError):
                parse(bad)

    def test_canonical_unchanged(self):
        parse = load_helper()
        self.assertEqual(parse("ff"), 255)
        self.assertEqual(parse("0xff"), 255)
        self.assertEqual(parse("0XFF"), 255)
        self.assertEqual(parse("0"), 0)
        self.assertEqual(parse(b"10"), 16)
        self.assertEqual(parse("deadBEEF"), int("deadBEEF", 16))

if __name__ == "__main__":
    unittest.main()
