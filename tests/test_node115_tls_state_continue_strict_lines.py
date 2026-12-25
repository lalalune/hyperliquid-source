#!/usr/bin/env python3
"""Strict objdump-exhibit lines for tools/node115_tls_state_continue.py.

The strict count used to be a bare regex sum over the exhibit text:
lines that did not match were silently dropped (a garbage row appended
to an exhibit left the count unchanged, so the exhibit text itself was
never checked) and rows with an odd-nibble byte column or a
punctuation "mnemonic" were counted.  strict_lines/strict_count must refuse every
malformed line instead, while the stored exhibits still count exactly
as recorded in records.json (positive controls first).
"""
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import node115_tls_state_continue as V

PACKET = os.path.join(
    ROOT, "research/work-items/RE-001-node115-lu-tls-state-continue")


def stored_text(name):
    with open(os.path.join(PACKET, name + ".objdump.txt"),
              encoding="utf-8") as f:
        return f.read()


class PositiveControls(unittest.TestCase):
    def test_stored_exhibits_count_as_recorded(self):
        with open(os.path.join(PACKET, "records.json"),
                  encoding="utf-8") as f:
            record = json.load(f)
        total = 0
        for exhibit in record["exhibits"]:
            text = stored_text(exhibit["name"])
            self.assertEqual(V.strict_count(text), exhibit["strict"],
                             exhibit["name"])
            total += exhibit["strict"]
        self.assertEqual(total, record["exhibit_totals"]["strict"])

    def test_headers_label_and_continuation(self):
        text = ("\n/path/hl-node:     file format elf64-x86-64\n\n\n"
                "Disassembly of section .text:\n\n"
                "00000000063ef410 <worker>:\n"
                " 63ef410:\t48 83 05 90 94 33 00 \taddq   $0x1,0x0(%rip)\n"
                " 63ef417:\t01 \n"
                " 63ef418:\tc3                   \tret\n")
        self.assertEqual(V.strict_count(text), 2)
        self.assertEqual(len(V.strict_lines(text)), 2)


class MalformedLinesRefused(unittest.TestCase):
    def setUp(self):
        self.text = stored_text("list_insert")

    def assert_refused(self, text):
        with self.assertRaises(ValueError):
            V.strict_lines(text)
        with self.assertRaises(ValueError):
            V.strict_count(text)

    def test_garbage_appended_is_not_dropped(self):
        self.assert_refused(self.text + "\ngarbage\n")
        self.assert_refused(
            self.text + " 63ef999:\tzz zz\tmov %rax,%rbx\n")

    def test_header_or_label_after_instructions_refused(self):
        for extra in ("Disassembly of section .text:\n",
                      "00000000063ef410 <worker>:\n",
                      "/path/hl-node:     file format elf64-x86-64\n",
                      "\n"):
            with self.subTest(extra=extra):
                self.assert_refused(self.text + extra)

    def test_previously_counted_fake_rows_refused(self):
        for text in (" 63ef410:\tf\tmov\n",
                     " 63ef410:\t55 55 55\t9push %rbp\n",
                     " 63ef410:\t55\t!ush %rbp\n",
                     " 63ef410:\t55\tPUSH %rbp\n",
                     " 63ef410: 55 push %rbp\n"):
            with self.subTest(text=text):
                self.assert_refused(text)

    def test_gap_repeat_and_reorder_refused(self):
        lines = self.text.splitlines()
        rows = [i for i, line in enumerate(lines)
                if line.startswith(" 63ef4")]
        dropped = lines[:rows[1]] + lines[rows[1] + 1:]
        self.assert_refused("\n".join(dropped))
        repeated = lines[:rows[0] + 1] + lines[rows[0]:]
        self.assert_refused("\n".join(repeated))

    def test_empty_and_non_text_input_refused(self):
        for bad in ("", "\n\n", None, 43, b" 63ef410:\t55\tpush %rbp",
                    [" 63ef410:\t55\tpush %rbp"]):
            with self.subTest(bad=bad):
                self.assert_refused(bad)


if __name__ == "__main__":
    unittest.main()
