"""Tests for the strict-tsv-join consolidation in tools/re010_action_msgpack_number_identifier_115.py.

A plain tab-join embeds any tab/CR/LF sitting inside a computed
field, so the written TSV record gains an extra column (or line)
and every column after that field shifts when the evidence is
read back. The tool now routes every computed tab-join through
_join_tsv_strict. The helper is loaded by AST extraction so the
test does not execute the tool's module-level verifier setup.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/re010_action_msgpack_number_identifier_115.py'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_join_tsv_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace["_join_tsv_strict"]
    raise AssertionError("_join_tsv_strict helper not found in " + str(TOOL))


class JoinTsvStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.join = staticmethod(load_helper())

    def test_positive_controls_unchanged(self):
        self.assertEqual(self.join("\t", ["a", "b", "c"]), "a\tb\tc")
        self.assertEqual(self.join("\t", []), "")
        self.assertEqual(self.join("\t", ["only"]), "only")
        self.assertEqual(self.join("\t", ["", ""]), "\t")
        self.assertEqual(self.join("\t", (str(x) for x in (1, 2))), "1\t2")
        self.assertEqual(self.join("\t", ["a b", "c:d", "-"]), "a b\tc:d\t-")

    def test_bytes_positive_controls(self):
        self.assertEqual(self.join(b"\t", [b"a", b"b"]), b"a\tb")
        self.assertEqual(self.join(b"\t", []), b"")

    def test_delimiter_in_field_refused(self):
        # Each of these would silently add a column/line to the
        # record under a plain tab-join.
        for bad in ("x\ty", "x\ny", "x\ry", "\tlead", "tail\n"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.join("\t", ["ok", bad, "ok"])

    def test_bytes_delimiter_in_field_refused(self):
        for bad in (b"x\ty", b"x\ny", b"x\ry"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                self.join(b"\t", [b"ok", bad])

    def test_all_eligible_sites_wrapped(self):
        source = TOOL.read_text(encoding="utf-8")
        self.assertEqual(source.count("_join_tsv_strict("), 2)


if __name__ == "__main__":
    unittest.main()
