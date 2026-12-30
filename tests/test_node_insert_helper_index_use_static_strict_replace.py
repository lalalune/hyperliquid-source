import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/node_insert_helper_index_use_static.py'


def _literal_old(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def qualifying(node):
    return (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "replace"
            and not node.keywords
            and 2 <= len(node.args) <= 3
            and not _literal_old(node.args[0]))


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_replace_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         str(TOOL), "exec"), namespace)
            return namespace["_replace_strict"]
    raise AssertionError("_replace_strict helper not found in " + str(TOOL))


class StrictReplaceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = staticmethod(load_helper())

    def test_no_bare_replace_of_computed_old_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        helper_ids = {id(n) for fn in tree.body
                      if isinstance(fn, ast.FunctionDef)
                      and fn.name == "_replace_strict"
                      for n in ast.walk(fn)}
        self.assertEqual([n for n in ast.walk(tree)
                          if qualifying(n) and id(n) not in helper_ids], [])

    def test_nonempty_old_delegates_identically(self):
        self.assertEqual(self.check("hyperliquid", "hyper", "super"), "superliquid")
        self.assertEqual(self.check("aaa", "a", "b", 2), "bba")
        self.assertEqual(self.check("hyperliquid", "zz", "yy"), "hyperliquid")
        self.assertEqual(self.check(b"\x00\x01data", b"data", b"meta"), b"\x00\x01meta")

    def test_empty_old_refused_not_insert_everywhere(self):
        # Defect shown: a computed old that collapsed to empty
        # inserts new throughout the value instead of failing.
        self.assertEqual("abc".replace("", "-"), "-a-b-c-")
        with self.assertRaises(ValueError):
            self.check("abc", "", "-")
        with self.assertRaises(ValueError):
            self.check(b"abc", b"", b"-")


if __name__ == "__main__":
    unittest.main()
