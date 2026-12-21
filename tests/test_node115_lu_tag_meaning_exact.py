#!/usr/bin/env python3
"""Exact-int guard tests for text_at() in tools/node115_lu_tag_meaning.py.

AST-extracts text_at() and points NODE at a temp file, so the node
binary and packet files are never touched.
"""
import ast
import os
import tempfile
import unittest
from pathlib import Path

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_tag_meaning.py")


def load(node_path):
    with open(TOOL, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "text_at":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {"NODE": node_path}
            exec(compile(mod, TOOL, "exec"), ns)
            return ns["text_at"]
    raise AssertionError("text_at() not found")


class ExactTest(unittest.TestCase):
    def test_exact_int_args(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "node"
            path.write_bytes(bytes([i % 256 for i in range(5120)]))
            f = load(path)
            self.assertEqual(f(0x1000, 4, 0), b"\x00\x01\x02\x03")
            self.assertEqual(f(0x1000, 4, 0x1000), b"\x00\x01\x02\x03")
            for args in ((True, 4, 0), (0x1000, True, 0), (0x1000, 4, True),
                         (4096.0, 4, 0), (0x1000, 4.0, 0), ("4096", 4, 0),
                         (0x1000, 4, None)):
                with self.assertRaises(TypeError):
                    f(*args)
            for args in ((0x1000, -1, 0), (0, 4, 0x1000), (0x1000, 4, -1),
                         (-1, 4, 0)):
                with self.assertRaises(ValueError):
                    f(*args)


if __name__ == "__main__":
    unittest.main()
