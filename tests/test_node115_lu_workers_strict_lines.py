#!/usr/bin/env python3
"""Strict objdump-exhibit lines for tools/node115_lu_workers.py.

The strict count used to be a bare regex sum: lines that did not match
were silently dropped (a garbage row appended to an exhibit left the
count unchanged), rows with an odd-nibble byte column or a punctuation
"mnemonic" were counted, and exhibit_bytes never looked at the
mnemonic column at all.  strict_lines/strict_count must refuse every
malformed line instead, while the stored exhibits still count exactly
as recorded (positive controls first).
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import node115_lu_workers as V


def stored_rows(name):
    path = os.path.join(V.PACKET_DIR, name + ".objdump.txt")
    with open(path, encoding="utf-8") as f:
        return f.read().splitlines()


class PositiveControls(unittest.TestCase):
    def test_stored_exhibits_count_as_recorded(self):
        for name, _start, _end, strict in V.EXCERPTS:
            rows = stored_rows(name)
            self.assertEqual(V.strict_count(rows), strict, name)
            self.assertEqual(len(V.strict_lines(rows)), strict, name)

    def test_continuation_row_is_tiled_not_counted(self):
        rows = [" 63c1000:\t48 83 05 90 94 33 00 \taddq   $0x1,0x0(%rip)",
                " 63c1007:\t01 ",
                " 63c1008:\tc3                   \tret"]
        self.assertEqual(V.strict_count(rows), 2)
        self.assertEqual(V.exhibit_bytes(rows, 0x63C1000),
                         bytes.fromhex("4883059094330001c3"))

    def test_mnemonic_without_operands(self):
        self.assertEqual(V.strict_count([" 63c1000:\tc3\tret"]), 1)


class MalformedLinesRefused(unittest.TestCase):
    def setUp(self):
        self.rows = stored_rows(V.EXCERPTS[0][0])

    def assert_refused(self, rows):
        with self.assertRaises(ValueError):
            V.strict_lines(rows)
        with self.assertRaises(ValueError):
            V.strict_count(rows)

    def test_garbage_appended_is_not_dropped(self):
        self.assert_refused(self.rows + ["garbage line not objdump"])

    def test_blank_header_and_label_rows_refused(self):
        for extra in ("", "Disassembly of section .text:",
                      "00000000063c1930 <worker>:",
                      "/path/hl-node:     file format elf64-x86-64"):
            with self.subTest(extra=extra):
                self.assert_refused([extra] + self.rows)

    def test_fake_mnemonic_column_refused(self):
        bad = list(self.rows)
        bad[2] = bad[2].replace("mov", "!ov")
        self.assert_refused(bad)
        with self.assertRaises(ValueError):
            V.exhibit_bytes(bad, V.EXCERPTS[0][1])

    def test_odd_nibble_and_uppercase_bytes_refused(self):
        for row in (" 63c1930:\tf3 0\tendbr64",
                    " 63c1930:\tF3 0F 1E FA\tendbr64",
                    " 63c1930:\tf30f1efa\tendbr64"):
            with self.subTest(row=row):
                self.assert_refused([row])

    def test_uppercase_mnemonic_and_missing_tabs_refused(self):
        for row in (" 63c1930:\tf3 0f 1e fa\tENDBR64",
                    " 63c1930: f3 0f 1e fa endbr64",
                    "63c1930:\tf3 0f 1e fa\tendbr64",
                    " 63c1930:\tf3 0f 1e fa\t",
                    " 63c1930:\tf3 0f 1e fa\tendbr64   "):
            with self.subTest(row=row):
                self.assert_refused([row])

    def test_gap_repeat_and_reorder_refused(self):
        self.assert_refused(self.rows[:2] + self.rows[3:])
        self.assert_refused(self.rows[:1] + self.rows)
        self.assert_refused([self.rows[1], self.rows[0]] + self.rows[2:])

    def test_continuation_without_trailing_space_refused(self):
        self.assert_refused([" 63c1000:\t48 83 05 90 94 33 00\taddq $0x1",
                             " 63c1007:\t01",
                             " 63c1008:\tc3\tret"])

    def test_empty_and_non_text_input_refused(self):
        for bad in ([], (), None, " 63c1930:\tc3\tret", 16, b"rows"):
            with self.subTest(bad=bad):
                self.assert_refused(bad)
        self.assert_refused([self.rows[0], None])
        self.assert_refused([self.rows[0].encode()])


if __name__ == "__main__":
    unittest.main()
