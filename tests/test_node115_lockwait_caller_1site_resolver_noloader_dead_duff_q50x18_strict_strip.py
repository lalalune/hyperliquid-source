"""Tests for the strict-strip consolidation in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

Built-in str.strip()/lstrip()/rstrip() with no argument also strip
exotic Unicode whitespace (\\v, \\f, \\x1c-\\x1f, \\x85, \\xa0,
\\u1680, \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f,
\\u3000; bytes also \\v/\\f), not only canonical space/tab/CR/LF.
Exotic padding around a record of the canonical evidence/manifest
text this tool trims would be silently eaten and the record
accepted as canonical. The tool now routes every computed no-arg
strip/lstrip/rstrip through _strip_strict. The helper is loaded by
AST extraction so the test does not execute the tool's
module-level verifier setup.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strip_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_strip_strict"]
    raise AssertionError("_strip_strict helper not found in " + str(TOOL))


class StripStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.strip = staticmethod(load_helper())

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.strip("  x  "), "x")
        self.assertEqual(self.strip("\t\r\nx\n\r\t"), "x")
        self.assertEqual(self.strip(""), "")
        self.assertEqual(self.strip("   "), "")
        self.assertEqual(self.strip("x"), "x")
        self.assertEqual(self.strip("a b"), "a b")

    def test_sides_unchanged(self):
        self.assertEqual(self.strip("  x  ", "left"), "x  ")
        self.assertEqual(self.strip("  x  ", "right"), "  x")

    def test_interior_exotic_preserved(self):
        # strip() never touched the interior; neither does the helper.
        self.assertEqual(self.strip(" a\xa0b "), "a\xa0b")
        self.assertEqual(self.strip("x\xa0", "left"), "x\xa0")
        self.assertEqual(self.strip("\xa0x", "right"), "\xa0x")

    def test_bytes_positive_controls(self):
        self.assertEqual(self.strip(b" \t\r\nx\n "), b"x")
        self.assertEqual(self.strip(b"  x  ", "left"), b"x  ")
        self.assertEqual(self.strip(b"  x  ", "right"), b"  x")

    def test_exotic_str_padding_refused(self):
        for bad in ("\v", "\f", "\x1c", "\x1d", "\x1e", "\x1f",
                    "\x85", "\xa0", "\u1680", "\u2000", "\u2007",
                    "\u2028", "\u2029", "\u202f", "\u205f", "\u3000"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.strip(bad + "record")
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.strip("record" + bad)
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.strip(" " + bad + "record")
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.strip(bad + "record", "left")
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.strip("record" + bad, "right")

    def test_exotic_bytes_padding_refused(self):
        for bad in (b"\v", b"\f"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.strip(bad + b"record")
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.strip(b"record" + bad)

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_strip_strict("), 11)


if __name__ == "__main__":
    unittest.main()
