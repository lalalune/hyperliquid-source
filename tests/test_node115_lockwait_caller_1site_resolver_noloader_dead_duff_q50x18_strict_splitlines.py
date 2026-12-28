"""Tests for the strict-splitlines consolidation in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

Built-in str.splitlines() also breaks on exotic boundaries
(\\v, \\f, \\x1c-\\x1e, \\x85, \\u2028, \\u2029), and
bytes.splitlines() on \\v, \\f, \\x1c-\\x1e and the raw byte
\\x85 -- not only on canonical newlines. One such boundary inside
a record of the evidence/manifest text this tool splits would
silently split the record into two lines and shift every
line-based check after it. The tool now routes every computed
splitlines() through _splitlines_strict. The helper is loaded by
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
        if isinstance(node, ast.FunctionDef) and node.name == "_splitlines_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_splitlines_strict"]
    raise AssertionError("_splitlines_strict helper not found in " + str(TOOL))


class SplitlinesStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.split = staticmethod(load_helper())

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.split("a\nb\nc"), ["a", "b", "c"])
        self.assertEqual(self.split("a\nb\n"), ["a", "b"])
        self.assertEqual(self.split("a\r\nb\r\n"), ["a", "b"])
        self.assertEqual(self.split(""), [])
        self.assertEqual(self.split("single"), ["single"])
        self.assertEqual(self.split("a\n\nb"), ["a", "", "b"])

    def test_keepends_unchanged(self):
        self.assertEqual(self.split("a\nb\n", keepends=True), ["a\n", "b\n"])
        self.assertEqual(self.split("a\r\nb", True), ["a\r\n", "b"])

    def test_bytes_positive_controls(self):
        self.assertEqual(self.split(b"a\nb\r\nc"), [b"a", b"b", b"c"])
        self.assertEqual(self.split(b"a\nb\n", keepends=True), [b"a\n", b"b\n"])

    def test_exotic_str_boundaries_refused(self):
        # Each of these would silently split one record into two
        # lines under built-in splitlines().
        for bad in ("\v", "\f", "\x1c", "\x1d", "\x1e",
                    "\x85", "\u2028", "\u2029"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.split("record" + bad + "tail\nnext")

    def test_exotic_bytes_boundaries_refused(self):
        for bad in (b"\v", b"\f", b"\x1c", b"\x1d", b"\x1e", b"\x85"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.split(b"record" + bad + b"tail\nnext")

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_splitlines_strict("), 7)


if __name__ == "__main__":
    unittest.main()
