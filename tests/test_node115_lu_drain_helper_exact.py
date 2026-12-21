#!/usr/bin/env python3
"""Exact-int guard tests for read() in tools/node115_lu_drain_helper.py.

AST-extracts the nested read() from main(); subprocess is stubbed so
no binary or packet file is ever touched.
"""
import ast
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "tools", "node115_lu_drain_helper.py")


class _Result:
    stdout = " de ad\n"


class _FakeSubprocess:
    calls = []

    @staticmethod
    def run(args, capture_output, text, check):
        _FakeSubprocess.calls.append(args)
        return _Result()


def load_read():
    with open(TOOL, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "read":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {"subprocess": _FakeSubprocess, "BINARY": "node"}
            exec(compile(mod, TOOL, "exec"), ns)
            return ns["read"]
    raise AssertionError("read() not found")


class ReadExactTest(unittest.TestCase):
    def test_exact_int_va_and_positive_int_n(self):
        read = load_read()
        _FakeSubprocess.calls = []
        self.assertEqual(read(0x1000, 2), bytes.fromhex("dead"))
        self.assertEqual(_FakeSubprocess.calls[0][4], "0")
        self.assertEqual(_FakeSubprocess.calls[0][6], "2")
        for va, n in ((True, 2), (0x1000, True), (4096.0, 2),
                      (0x1000, 2.0), ("4096", 2), (0x1000, None)):
            with self.assertRaises(TypeError):
                read(va, n)
        for va, n in ((0, 2), (0xFFF, 2), (0x1000, 0), (0x1000, -1)):
            with self.assertRaises(ValueError):
                read(va, n)
        # Guards fire before od is ever invoked.
        self.assertEqual(len(_FakeSubprocess.calls), 1)


if __name__ == "__main__":
    unittest.main()
