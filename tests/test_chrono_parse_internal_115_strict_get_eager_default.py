"""Strict eager-default regression tests for tools/chrono_parse_internal_115.py.

The tool module is not imported (it needs the node #115 binary and sibling
tools); the helper is extracted by AST and exercised directly, and the
rewritten call site is checked in the source text.
"""
import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools/chrono_parse_internal_115.py"
HELPER = "_lazy_get"
OLD_SITE = 'relative.get(table + 16 * index, struct.unpack_from("<Q", image.blob, image.offset(table + 16 * index))[0])'
NEW_SITE = '_lazy_get(relative, table + 16 * index, lambda: struct.unpack_from("<Q", image.blob, image.offset(table + 16 * index))[0])'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == HELPER:
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace[HELPER]
    raise AssertionError("helper %s not found in %s" % (HELPER, TOOL))


class EagerDefaultTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fn = staticmethod(load_helper())
        cls.source = TOOL.read_text(encoding="utf-8")

    def test_helper_defined_once(self):
        self.assertEqual(self.source.count("def " + HELPER + "("), 1)

    def test_site_rewritten(self):
        self.assertIn(NEW_SITE, self.source)
        self.assertNotIn(OLD_SITE, self.source)

    def test_present_key_never_builds_default(self):
        calls = []
        def factory():
            calls.append(1)
            raise KeyError("component")
        self.assertEqual(self.fn({"dependency": "dep"}, "dependency", factory), "dep")
        self.assertEqual(calls, [])

    def test_absent_key_builds_default_once(self):
        calls = []
        def factory():
            calls.append(1)
            return "fallback"
        self.assertEqual(self.fn({}, "dependency", factory), "fallback")
        self.assertEqual(calls, [1])

    def test_old_eager_default_raises_on_present_key(self):
        # Counterexample: the pre-fix shape evaluates the fallback subscript
        # even when the key is present.
        row = {"dependency": "dep"}
        with self.assertRaises(KeyError):
            row.get("dependency", row["component"])


if __name__ == "__main__":
    unittest.main()
