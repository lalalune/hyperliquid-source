import ast, os, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_bintableinit_caller_walk_5sites.py'

def load_helper():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_expanduser":
            ns = {"os": os}
            exec(ast.get_source_segment(src, node), ns)
            return ns["_strict_expanduser"]
    raise AssertionError("helper missing")

class StrictExpanduserTest(unittest.TestCase):
    def test_no_bare_expanduser_outside_helper(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bad = []
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "_strict_expanduser":
                continue
            for n in ast.walk(node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "expanduser":
                    bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_unexpanded_home_silent_without_helper(self):
        self.assertEqual(os.path.expanduser("~no_such_user_zzz_strict/path"),
                         "~no_such_user_zzz_strict/path")

    def test_unexpanded_home_raises_with_helper(self):
        expand = load_helper()
        with self.assertRaises(ValueError):
            expand("~no_such_user_zzz_strict/path")

    def test_plain_and_home_paths_unchanged(self):
        expand = load_helper()
        self.assertEqual(expand("/plain/path"), "/plain/path")
        self.assertEqual(expand("~/workspace"), os.path.expanduser("~/workspace"))

if __name__ == "__main__":
    unittest.main()
