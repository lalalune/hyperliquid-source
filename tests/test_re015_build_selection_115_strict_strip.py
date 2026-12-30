import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/re015_build_selection_115.py'
METHODS = ("strip", "lstrip", "rstrip", "removeprefix", "removesuffix")


def _literal(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def qualifying(node):
    return (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in METHODS
            and not node.keywords
            and len(node.args) == 1
            and not _literal(node.args[0]))


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strip_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         str(TOOL), "exec"), namespace)
            return namespace["_strip_strict"]
    raise AssertionError("_strip_strict helper not found in " + str(TOOL))


class StrictStripTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = staticmethod(load_helper())

    def test_no_bare_strip_of_computed_chars_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        helper_ids = {id(n) for fn in tree.body
                      if isinstance(fn, ast.FunctionDef)
                      and fn.name == "_strip_strict"
                      for n in ast.walk(fn)}
        self.assertEqual([n for n in ast.walk(tree)
                          if qualifying(n) and id(n) not in helper_ids], [])

    def test_nonempty_argument_delegates_identically(self):
        self.assertEqual(self.check("xxabcxx", "strip", "x"), "abc")
        self.assertEqual(self.check("xxabcxx", "lstrip", "x"), "abcxx")
        self.assertEqual(self.check("xxabcxx", "rstrip", "x"), "xxabc")
        self.assertEqual(self.check("pre-abc", "removeprefix", "pre-"), "abc")
        self.assertEqual(self.check("abc-suf", "removesuffix", "-suf"), "abc")
        self.assertEqual(self.check(" abc ", "strip", None), "abc")
        self.assertEqual(self.check(b"xxabcxx", "strip", b"x"), b"abc")
        self.assertEqual(self.check("abc", "removeprefix", "zz"), "abc")

    def test_empty_argument_refused_not_silent_noop(self):
        self.assertEqual(" abc ".strip(""), " abc ")
        self.assertEqual("abc".removeprefix(""), "abc")
        self.assertEqual("abc".removesuffix(""), "abc")
        for method in METHODS:
            with self.assertRaises(ValueError):
                self.check(" abc ", method, "")
        with self.assertRaises(ValueError):
            self.check(b"abc", "strip", b"")


if __name__ == "__main__":
    unittest.main()
