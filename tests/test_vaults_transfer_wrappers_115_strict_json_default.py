"""Strict json-default regression tests for tools/vaults_transfer_wrappers_115.py.

The tool module is not imported (it needs the node #115 binary and sibling
tools); the helper, where one is added, is extracted by AST and exercised
directly, and the rewritten call site is checked in the source text.
"""
import ast
import json
import unittest
from decimal import Decimal
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools/vaults_transfer_wrappers_115.py"

class StrictJsonDefaultTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        ast.parse(cls.source)

    def test_site_rewritten(self):
        self.assertIn('json.dumps(evidence, indent=1, sort_keys=True)', self.source)
        self.assertNotIn('json.dumps(evidence, indent=1, sort_keys=True, default=str)', self.source)

    def test_native_values_render_identically(self):
        value = {"b": [1, 2], "a": "x", "c": None, "d": True, "e": (1, 2)}
        self.assertEqual(json.dumps(value, sort_keys=True),
                         '{"a": "x", "b": [1, 2], "c": null, "d": true, "e": [1, 2]}')
        self.assertEqual(json.dumps(value, sort_keys=True, default=str),
                         json.dumps(value, sort_keys=True))

    def test_non_json_values_now_refuse(self):
        for bad in (b"abc", {1, 2}, Decimal("1.5"), object()):
            with self.assertRaises(TypeError):
                json.dumps({"x": bad}, sort_keys=True)

    def test_old_default_str_masked_and_collided(self):
        # Counterexample: default=str stringified bytes as their repr, so a
        # bytes value and the literal repr string rendered identically.
        self.assertEqual(json.dumps({"x": b"abc"}, default=str),
                         json.dumps({"x": "b'abc'"}, default=str))
        self.assertEqual(json.dumps({"x": {1, 2}}, default=str), '{"x": "{1, 2}"}')


if __name__ == "__main__":
    unittest.main()
