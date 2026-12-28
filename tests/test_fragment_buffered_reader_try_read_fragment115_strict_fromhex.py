"""Tests for the strict-fromhex consolidation in tools/fragment_buffered_reader_try_read_fragment115.py.

Built-in bytes.fromhex() silently ignores ASCII whitespace between
byte pairs and as padding, so a non-canonical spaced/padded hex
field would decode instead of being refused. The tool now routes
every plain computed bytes.fromhex() through _fromhex_strict
(space-replace/strip-normalised and literal sites are left alone).
The helper is loaded by AST extraction so the test does not execute
the tool module-level verifier setup.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/fragment_buffered_reader_try_read_fragment115.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_fromhex_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_fromhex_strict"]
    raise AssertionError("_fromhex_strict helper not found in " + str(TOOL))


class FromhexStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fromhex = staticmethod(load_helper())

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.fromhex("deadbeef"), bytes.fromhex("deadbeef"))
        self.assertEqual(self.fromhex("DEAD"), b"\xde\xad")
        self.assertEqual(self.fromhex("00ff10"), b"\x00\xff\x10")
        self.assertEqual(self.fromhex(""), b"")

    def test_spaced_padded_refused(self):
        for bad in ("de ad", " dead", "dead ", "de\tad", "de\nad",
                    "0xdead", "de-ad", "de:ad", "zz"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.fromhex(bad)

    def test_odd_length_still_raises(self):
        with self.assertRaises(ValueError):
            self.fromhex("dea")

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_fromhex_strict("), 4)


if __name__ == "__main__":
    unittest.main()
