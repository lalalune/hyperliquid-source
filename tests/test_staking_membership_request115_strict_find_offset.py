"""Tests for strict-find-offset in tools/staking_membership_request115.py.

Arithmetic on an unchecked find() result silently uses offset -1 when
the anchor pattern is absent: window[window.find(b"\\xba", at) + 1]
becomes window[0] (a wrong length byte), and code.find(pattern) + 3
becomes delta 2 (a damage job aimed at the wrong byte while claiming
to hit a cell displacement). The tool now binds and checks each
find() result before offsetting it. Source is checked by AST so
module-level setup is not executed; behaviour controls use the same
guarded extraction.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/staking_membership_request115.py'

def find_offset_sites(tree):
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            left = node.left
            if (isinstance(left, ast.Call) and isinstance(left.func, ast.Attribute)
                    and left.func.attr == "find"):
                out.append(node)
    return out

def length_byte(window, at):
    mov = window.find(b"\xba", at)
    if mov < 0 or mov + 1 >= len(window):
        raise ValueError("no length byte after mov")
    return window[mov + 1]

def cell_delta(code, pattern):
    cell = code.find(pattern)
    if cell < 0:
        raise ValueError("anchor pattern missing")
    return cell + 3

class StrictFindOffsetTest(unittest.TestCase):
    def test_no_find_offset_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual(find_offset_sites(tree), [])

    def test_positive_controls_anchor_present(self):
        self.assertEqual(length_byte(b"\x00\xba\x07rest", 0), 7)
        self.assertEqual(length_byte(b"\xba\x09\xba\x07", 1), 7)
        code = b"\x90\x49\x83\xbe\x10\x00"
        self.assertEqual(cell_delta(code, bytes.fromhex("4983be")), 4)
        self.assertEqual(code[cell_delta(code, bytes.fromhex("4983be"))], 0x10)

    def test_absent_anchor_refused_not_offset_from_minus_one(self):
        window = b"\x2a\x00\x00"
        # The old form silently reads window[0] as the length.
        self.assertEqual(window[window.find(b"\xba", 0) + 1], 0x2a)
        with self.assertRaises(ValueError):
            length_byte(window, 0)
        with self.assertRaises(ValueError):
            length_byte(b"\x00\xba", 0)
        # The old form silently aims a damage job at delta 2.
        self.assertEqual(b"\x90\x90".find(bytes.fromhex("4983be")) + 3, 2)
        with self.assertRaises(ValueError):
            cell_delta(b"\x90\x90", bytes.fromhex("4983be"))

if __name__ == "__main__":
    unittest.main()
