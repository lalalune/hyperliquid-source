"""Tests for the strict-split consolidation in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

Built-in str.split() with no argument splits not only on canonical
space/tab/CR/LF but on every Unicode whitespace (\v, \f,
\x1c-\x1f, \x85, \xa0, \u1680, \u2000-\u200a, \u2028,
\u2029, \u202f, \u205f, \u3000), so a canonical evidence record
containing exotic whitespace would be silently re-tokenised into
extra fields. The tool now routes every computed no-arg split()
through _split_strict. The helper is loaded by AST extraction so
the test does not execute the tool's module-level verifier setup.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_split_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_split_strict"]
    raise AssertionError("_split_strict helper not found in " + str(TOOL))


class SplitStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.split = staticmethod(load_helper())

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.split("mov rax, rbx"), ["mov", "rax,", "rbx"])
        self.assertEqual(self.split("  a\tb\r\nc  "), ["a", "b", "c"])
        self.assertEqual(self.split(""), [])
        self.assertEqual(self.split("   "), [])
        self.assertEqual(self.split("single"), ["single"])
        self.assertEqual(self.split("a  b"), ["a", "b"])

    def test_bytes_positive_controls(self):
        self.assertEqual(self.split(b"a b\tc"), [b"a", b"b", b"c"])
        self.assertEqual(self.split(bytearray(b"a b")), [b"a", b"b"])

    def test_exotic_delimiters_refused(self):
        for bad in ("\v", "\f", "\x1c", "\x1d", "\x1e", "\x1f",
                    "\x85", "\xa0", "\u1680", "\u2000", "\u2007",
                    "\u2028", "\u2029", "\u202f", "\u205f", "\u3000"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.split("mov" + bad + "rax")
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.split(bad + "record")
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.split("record" + bad)

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_split_strict("), 3)


if __name__ == "__main__":
    unittest.main()
