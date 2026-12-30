import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/re010_action_msgpack_number_identifier_115.py'


def _is_row_name(name):
    return name in ("lines", "rows") or name.endswith(("_lines", "_rows"))


def qualifying(node):
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "join" and not node.keywords
            and len(node.args) == 1
            and isinstance(node.func.value, ast.Constant)
            and node.func.value.value == "\n"):
        return False
    arg = node.args[0]
    if isinstance(arg, ast.Name):
        return _is_row_name(arg.id)
    if isinstance(arg, (ast.GeneratorExp, ast.ListComp)):
        return True
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name):
        return _is_row_name(arg.func.id)
    return False


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_join_lines_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         str(TOOL), "exec"), namespace)
            return namespace["_join_lines_strict"]
    raise AssertionError("_join_lines_strict helper not found in " + str(TOOL))


class StrictLineJoinTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.join = staticmethod(load_helper())

    def test_no_bare_newline_join_of_rows_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual([n for n in ast.walk(tree) if qualifying(n)], [])

    def test_clean_rows_join_identically(self):
        rows = ["a\tb", "c\td", ""]
        self.assertEqual(self.join(rows), "\n".join(rows))
        self.assertEqual(self.join([]), "")
        self.assertEqual(self.join(["only"]), "only")
        self.assertEqual(self.join(row for row in rows), "\n".join(rows))
        self.assertEqual(self.join(["has spaces and: colons", "x|y"]),
                         "has spaces and: colons\nx|y")

    def test_embedded_break_refused_not_split(self):
        # Defect shown: a plain newline-join embeds an LF/CR inside a
        # computed row, so one record silently becomes two lines and
        # every following record shifts when read back.
        self.assertEqual("\n".join(["a", "b\nc", "d"]), "a\nb\nc\nd")
        with self.assertRaises(ValueError):
            self.join(["a", "b\nc", "d"])
        with self.assertRaises(ValueError):
            self.join(["a\rb"])
        with self.assertRaises(ValueError):
            self.join(["trailing\n"])


if __name__ == "__main__":
    unittest.main()
