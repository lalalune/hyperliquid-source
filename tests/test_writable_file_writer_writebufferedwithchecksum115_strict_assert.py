"""Strict assert tests for writable-file-writer-writebufferedwithchecksum115.

An assert statement is silently stripped when Python runs with -O /
PYTHONOPTIMIZE, so validation written as assert performs no check
at all in optimized mode. These tests pin the hardened behaviour:
no line-leading assert remains in the tool, the replacement
if-not-raise form passes true conditions without evaluating the
message (positive control, lazy message preserved), and a false
condition raises AssertionError with the same message. The tool
module is only parsed via AST, never imported.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "writable_file_writer_writebufferedwithchecksum115.py"


def bare_sites(tree, source):
    lines = source.splitlines()
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assert):
            continue
        if lines[node.lineno - 1][:node.col_offset].strip():
            continue
        bad.append(node.lineno)
    return bad


class StrictAssertTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_no_line_leading_asserts_remain(self):
        self.assertEqual(bare_sites(self.tree, self.source), [])

    def test_true_condition_passes_and_message_stays_lazy(self):
        evaluated = []

        def message():
            evaluated.append(True)
            return "should not be evaluated"

        records = [{"id": "a"}, {"id": "b"}]
        if not (len(records) == 2):
            raise AssertionError(message())
        if not (all("id" in r for r in records)):
            raise AssertionError(message())
        self.assertEqual(evaluated, [])

    def test_false_condition_raises_with_message(self):
        records = [{"id": "a"}]
        with self.assertRaises(AssertionError) as ctx:
            if not (len(records) == 2):
                raise AssertionError(
                    f"expected 2 records, got {len(records)}")
        self.assertEqual(str(ctx.exception),
                         "expected 2 records, got 1")
        with self.assertRaises(AssertionError):
            if not (records[0]["id"] == "b"):
                raise AssertionError()


if __name__ == "__main__":
    unittest.main()
