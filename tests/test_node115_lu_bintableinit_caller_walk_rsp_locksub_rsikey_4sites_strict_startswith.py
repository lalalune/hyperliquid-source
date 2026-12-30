import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites.py'


def _literal_prefix(node):
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (str, bytes))
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(_literal_prefix(e) for e in node.elts)
    return False


def qualifying(node):
    return (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "startswith"
            and not node.keywords
            and 1 <= len(node.args) <= 3
            and not _literal_prefix(node.args[0]))


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_startswith_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         str(TOOL), "exec"), namespace)
            return namespace["_startswith_strict"]
    raise AssertionError("_startswith_strict helper not found in " + str(TOOL))


class StrictStartswithTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = staticmethod(load_helper())

    def test_no_bare_startswith_of_computed_prefix_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        helper_ids = {id(n) for fn in tree.body
                      if isinstance(fn, ast.FunctionDef)
                      and fn.name == "_startswith_strict"
                      for n in ast.walk(fn)}
        self.assertEqual([n for n in ast.walk(tree)
                          if qualifying(n) and id(n) not in helper_ids], [])

    def test_nonempty_prefix_delegates_identically(self):
        self.assertTrue(self.check("hyperliquid", "hyper"))
        self.assertFalse(self.check("hyperliquid", "liquid"))
        self.assertTrue(self.check("hyperliquid", ("zz", "hyper")))
        self.assertFalse(self.check("hyperliquid", ("zz", "yy")))
        self.assertTrue(self.check("hyperliquid", "liquid", 5))
        self.assertFalse(self.check("hyperliquid", "liquid", 0, 5))
        self.assertTrue(self.check(b"\x00\x01data", b"\x00\x01"))
        self.assertFalse(self.check(b"\x00\x01data", b"\x01"))

    def test_empty_prefix_refused_not_unconditional_match(self):
        # Defect shown: a computed prefix that collapsed to empty
        # matches every value instead of failing at the check.
        self.assertTrue("anything".startswith(""))
        self.assertTrue("anything".startswith(("zz", "")))
        with self.assertRaises(ValueError):
            self.check("anything", "")
        with self.assertRaises(ValueError):
            self.check("anything", ())
        with self.assertRaises(ValueError):
            self.check("anything", ("zz", ""))
        with self.assertRaises(ValueError):
            self.check(b"anything", b"")


if __name__ == "__main__":
    unittest.main()
