#!/usr/bin/env python3
"""Strict objdump-exhibit lines for tools/node115_lu_opt_groups61_64_leaves.py.

The strict recount used to be a bare regex sum over the exhibit rows:
lines that did not match were silently dropped (a garbage row appended
to an exhibit left the count unchanged, so the exhibit text itself was
never checked) and a row with an odd-nibble byte column was counted.
strict_lines/strict_count must refuse every malformed line instead,
while the stored exhibits still count exactly as recorded in
records.json (positive controls first).
"""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import node115_lu_opt_groups61_64_leaves as V

PACKET = os.path.join(
    ROOT, "research/work-items/RE-001-node115-lu-opt-groups61-64-leaves")


def stored_rows(name):
    with open(os.path.join(PACKET, name + ".objdump.txt"),
              encoding="utf-8") as f:
        return f.read().splitlines()


class PositiveControls(unittest.TestCase):
    def test_stored_exhibits_count_as_recorded(self):
        with open(os.path.join(PACKET, "records.json"),
                  encoding="utf-8") as f:
            record = json.load(f)
        total = 0
        for exhibit in record["exhibits"]:
            rows = stored_rows(exhibit["name"])
            self.assertEqual(V.strict_count(rows), exhibit["strict"],
                             exhibit["name"])
            self.assertEqual(len(V.strict_lines(rows)),
                             exhibit["strict"], exhibit["name"])
            total += exhibit["strict"]
        self.assertEqual(total, record["totals"]["strict"])

    def test_headers_label_and_continuation(self):
        rows = ["",
                "artifacts/node/115/hl-node:     file format elf64-x86-64",
                "",
                "Disassembly of section .text:",
                "",
                "0000000006374540 <worker>:",
                " 6374540:\t48 83 05 90 94 33 00 \taddq   $0x1,0x0(%rip)",
                " 6374547:\t01 ",
                " 6374548:\tc3                   \tret"]
        self.assertEqual(V.strict_count(rows), 2)
        self.assertEqual(len(V.strict_lines(rows)), 2)


class MalformedLinesRefused(unittest.TestCase):
    def setUp(self):
        self.rows = stored_rows("prof_sys_thread_name")

    def assert_refused(self, rows):
        with self.assertRaises(ValueError):
            V.strict_lines(rows)
        with self.assertRaises(ValueError):
            V.strict_count(rows)

    def test_garbage_appended_is_not_dropped(self):
        self.assert_refused(self.rows + ["garbage"])
        self.assert_refused(
            self.rows + [" 6374999:\tzz zz\tmov %rax,%rbx"])

    def test_header_or_label_after_instructions_refused(self):
        for extra in ("Disassembly of section .text:",
                      "0000000006374540 <worker>:",
                      "artifacts/node/115/hl-node:     file format "
                      "elf64-x86-64",
                      ""):
            with self.subTest(extra=extra):
                self.assert_refused(self.rows + [extra])

    def test_previously_counted_fake_rows_refused(self):
        for row in (" 6374540:\tf\tmov",
                    " 6374540:\t55 55 55\t9push %rbp",
                    " 6374540:\t55\tPUSH %rbp",
                    " 6374540: 55 push %rbp"):
            with self.subTest(row=row):
                self.assert_refused([row])

    def test_gap_repeat_and_reorder_refused(self):
        insn = [i for i, row in enumerate(self.rows)
                if row.startswith(" 63745")]
        dropped = self.rows[:insn[1]] + self.rows[insn[1] + 1:]
        self.assert_refused(dropped)
        repeated = self.rows[:insn[0] + 1] + self.rows[insn[0]:]
        self.assert_refused(repeated)

    def test_empty_and_non_text_input_refused(self):
        for bad in ([], (), None, 43, " 6374540:\t55\tpush %rbp",
                    b"rows"):
            with self.subTest(bad=bad):
                self.assert_refused(bad)
        self.assert_refused(self.rows + [None])
        self.assert_refused([self.rows[-1].encode()])


if __name__ == "__main__":
    unittest.main()
