import ast, os, unittest
from pathlib import Path
from unittest import mock
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_bintableinit_caller_walk_10rsp_2sites.py'

def load_helper():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_environ_get":
            ns = {"os": os}
            exec(ast.get_source_segment(src, node), ns)
            return ns["_strict_environ_get"]
    raise AssertionError("helper missing")

class StrictEnvironGetTest(unittest.TestCase):
    def test_no_bare_two_arg_environ_get_outside_helper(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bad = []
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "_strict_environ_get":
                continue
            for n in ast.walk(node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and len(n.args) == 2:
                    v = n.func.value
                    if (isinstance(v, ast.Attribute) and v.attr == "environ") or (isinstance(v, ast.Name) and v.id == "environ"):
                        bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_empty_override_bypasses_default_without_helper(self):
        with mock.patch.dict(os.environ, {"HL_TEST_OVERRIDE": ""}):
            self.assertEqual(os.environ.get("HL_TEST_OVERRIDE", "/declared/default"), "")

    def test_empty_override_raises_with_helper(self):
        get = load_helper()
        with mock.patch.dict(os.environ, {"HL_TEST_OVERRIDE": ""}):
            with self.assertRaises(ValueError):
                get("HL_TEST_OVERRIDE", "/declared/default")

    def test_missing_and_set_unchanged(self):
        get = load_helper()
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(get("HL_TEST_OVERRIDE", "/declared/default"), "/declared/default")
        with mock.patch.dict(os.environ, {"HL_TEST_OVERRIDE": "/override/path"}):
            self.assertEqual(get("HL_TEST_OVERRIDE", "/declared/default"), "/override/path")

if __name__ == "__main__":
    unittest.main()
