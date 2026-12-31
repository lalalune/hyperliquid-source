import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
METHODS = ("get",)


def _literal(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes))


def qualifying(node):
    return (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in METHODS
            and not node.keywords
            and 1 <= len(node.args) <= 2
            and not _literal(node.args[0]))


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_get_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         str(TOOL), "exec"), namespace)
            return namespace["_get_strict"]
    raise AssertionError("_get_strict helper not found in " + str(TOOL))


class StrictGetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = staticmethod(load_helper())

    def test_no_bare_get_of_computed_key_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        helper_ids = {id(n) for fn in tree.body
                      if isinstance(fn, ast.FunctionDef)
                      and fn.name == "_get_strict"
                      for n in ast.walk(fn)}
        self.assertEqual([n for n in ast.walk(tree)
                          if qualifying(n) and id(n) not in helper_ids], [])

    def test_nonempty_key_delegates_identically(self):
        self.assertEqual(self.check({"a": 1}, "a"), 1)
        self.assertEqual(self.check({"a": 1}, "zz"), None)
        self.assertEqual(self.check({"a": 1}, "zz", 0), 0)
        self.assertEqual(self.check({0: "z"}, 0), "z")
        self.assertEqual(self.check({None: "n"}, None), "n")
        self.assertEqual(self.check({(1, 2): "t"}, (1, 2)), "t")
        self.assertEqual(self.check({b"k": 2}, b"k"), 2)

    def test_empty_key_refused_not_silent_default(self):
        self.assertEqual({"a": 1}.get(""), None)
        self.assertEqual({"a": 1}.get("", 0), 0)
        with self.assertRaises(ValueError):
            self.check({"a": 1}, "")
        with self.assertRaises(ValueError):
            self.check({"a": 1}, "", 0)
        with self.assertRaises(ValueError):
            self.check({b"a": 1}, b"")


if __name__ == "__main__":
    unittest.main()
