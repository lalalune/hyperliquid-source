"""Strict json-default regression tests for tools/dex_registry_stage_writers_115.py.

The tool module is not imported (it needs the node #115 binary and sibling
tools); the helper, where one is added, is extracted by AST and exercised
directly, and the rewritten call site is checked in the source text.
"""
import ast
import json
import unittest
from decimal import Decimal
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools/dex_registry_stage_writers_115.py"

def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_json_default":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_strict_json_default"]
    raise AssertionError("helper not found in %s" % TOOL)


class StrictJsonDefaultTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fn = staticmethod(load_helper())
        cls.source = TOOL.read_text(encoding="utf-8")
        ast.parse(cls.source)

    def test_helper_defined_once_and_used(self):
        self.assertEqual(self.source.count("def _strict_json_default("), 1)
        self.assertEqual(self.source.count("default=_strict_json_default"), 1)

    def test_site_rewritten(self):
        self.assertNotIn('default=lambda o: o.hex() if isinstance(o, bytes) else str(o)', self.source)

    def test_bytes_render_as_hex(self):
        self.assertEqual(self.fn(b"\x00\xff"), "00ff")
        self.assertEqual(json.dumps({"x": b"ab"}, default=self.fn), '{"x": "6162"}')
        self.assertEqual(json.dumps({"x": (b"ab", 1)}, default=self.fn),
                         '{"x": ["6162", 1]}')

    def test_native_values_render_identically(self):
        value = {"b": [1, 2], "a": "x", "c": None, "d": True}
        self.assertEqual(json.dumps(value, sort_keys=True, default=self.fn),
                         json.dumps(value, sort_keys=True))

    def test_other_non_json_values_refuse(self):
        for bad in ({1, 2}, Decimal("1.5"), object()):
            with self.assertRaises(TypeError):
                self.fn(bad)
            with self.assertRaises(TypeError):
                json.dumps({"x": bad}, default=self.fn)

    def test_old_default_masked_and_collided(self):
        # Counterexample: the pre-fix default stringified non-bytes values,
        # so a set and its literal spelling rendered identically.
        old = lambda v: v.hex() if isinstance(v, bytes) else str(v)
        self.assertEqual(json.dumps({"x": {1, 2}}, default=old),
                         json.dumps({"x": "{1, 2}"}, default=old))


if __name__ == "__main__":
    unittest.main()
