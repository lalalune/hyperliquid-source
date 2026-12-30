import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_bintableinit_caller_walk_60rsp_4sites.py'
METHODS = ("find", "rfind", "index", "rindex", "count")


def _literal(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def qualifying(node):
    return (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in METHODS
            and not node.keywords
            and 1 <= len(node.args) <= 3
            and not _literal(node.args[0]))


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_search_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         str(TOOL), "exec"), namespace)
            return namespace["_search_strict"]
    raise AssertionError("_search_strict helper not found in " + str(TOOL))


class StrictSearchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = staticmethod(load_helper())

    def test_no_bare_search_of_computed_needle_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        helper_ids = {id(n) for fn in tree.body
                      if isinstance(fn, ast.FunctionDef)
                      and fn.name == "_search_strict"
                      for n in ast.walk(fn)}
        self.assertEqual([n for n in ast.walk(tree)
                          if qualifying(n) and id(n) not in helper_ids], [])

    def test_nonempty_needle_delegates_identically(self):
        self.assertEqual(self.check("hyperliquid", "find", "liquid"), 5)
        self.assertEqual(self.check("hyperliquid", "find", "zz"), -1)
        self.assertEqual(self.check("aaa", "rfind", "a"), 2)
        self.assertEqual(self.check("hyperliquid", "index", "liquid"), 5)
        self.assertEqual(self.check("aaa", "rindex", "a"), 2)
        self.assertEqual(self.check("aaa", "count", "a"), 3)
        self.assertEqual(self.check("aaa", "count", "a", 1), 2)
        self.assertEqual(self.check(b"data", "find", b"ta"), 2)
        self.assertEqual(self.check(["", "a"], "index", ""), 0)
        self.assertEqual(self.check(["a", "a"], "count", "a"), 2)

    def test_empty_needle_refused_not_matched_everywhere(self):
        self.assertEqual("abc".find(""), 0)
        self.assertEqual("abc".index(""), 0)
        self.assertEqual("abc".count(""), 4)
        for method in METHODS:
            with self.assertRaises(ValueError):
                self.check("abc", method, "")
        with self.assertRaises(ValueError):
            self.check(b"abc", "find", b"")


if __name__ == "__main__":
    unittest.main()
