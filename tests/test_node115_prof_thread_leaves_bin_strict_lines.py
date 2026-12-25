#!/usr/bin/env python3
"""Strict-lines tests for tools/node115_prof_thread_leaves_bin.py.

Positive controls first: every stored exhibit in
research/work-items/RE-001-node115-lu-prof-thread-leaves-bin still counts exactly as recorded in
records.json. Then the malformed-line family the old bare regex
sum silently dropped (or miscounted) must raise ValueError.
"""
import importlib.util
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "node115_prof_thread_leaves_bin", os.path.join(ROOT, "tools", "node115_prof_thread_leaves_bin.py"))
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)
PACKET = os.path.join(ROOT, "research", "work-items", "RE-001-node115-lu-prof-thread-leaves-bin")

SYNTHETIC = [
    "",
    "artifacts/node/115/hl-node:     file format elf64-x86-64",
    "",
    "Disassembly of section .text:",
    "",
    "0000000006373840 <leaf>:",
    " 6373840:\tf3 0f 1e fa          \tendbr64",
    " 6373844:\t48 83 ec 08          \tsub    $0x8,%rsp",
    " 6373848:\t48 b8 01 02 03 04 05 \tmovabs $0x807060504030201,%rax",
    " 637384f:\t06 07 08 ",
    " 6373852:\tc3                   \tret",
]


class StoredExhibits(unittest.TestCase):
    def test_stored_exhibits_count_as_recorded(self):
        with open(os.path.join(PACKET, "records.json")) as fh:
            rec = json.load(fh)
        total = 0
        for ex in rec["exhibits"]:
            with open(os.path.join(
                    PACKET, ex["name"] + ".objdump.txt")) as fh:
                lines = fh.read().splitlines()
            self.assertEqual(MOD.strict_count(lines), ex["strict"],
                             ex["name"])
            total += ex["strict"]
        self.assertEqual(total, rec["exhibit_totals"]["strict"])

    def test_synthetic_header_label_continuation(self):
        rows = MOD.strict_lines(SYNTHETIC)
        self.assertEqual([r[2] for r in rows],
                         ["endbr64", "sub", "movabs", "ret"])
        self.assertEqual(MOD.strict_count(SYNTHETIC), 4)


class MalformedRefused(unittest.TestCase):
    def assert_refused(self, lines):
        with self.assertRaises(ValueError):
            MOD.strict_count(lines)

    def test_garbage_appended(self):
        self.assert_refused(SYNTHETIC + ["GARBAGE ROW"])

    def test_uppercase_hex_row(self):
        self.assert_refused(
            SYNTHETIC + [" 6373853:\tE8 00 00 00 00\tcall   63f0d70"])

    def test_odd_nibble_byte_column(self):
        self.assert_refused(
            SYNTHETIC + [" 6373853:\tf\tcall   63f0d70"])

    def test_missing_byte_column(self):
        self.assert_refused(SYNTHETIC + [" 6373853: call 63f0d70"])

    def test_duplicate_row(self):
        self.assert_refused(SYNTHETIC + [SYNTHETIC[-1]])

    def test_gap_row(self):
        self.assert_refused(
            SYNTHETIC + [" 6373860:\tc3                   \tret"])

    def test_shuffled_rows(self):
        lines = list(SYNTHETIC)
        lines[-1], lines[-3] = lines[-3], lines[-1]
        self.assert_refused(lines)

    def test_header_after_instructions(self):
        self.assert_refused(SYNTHETIC + ["", "Disassembly of section .text:"])

    def test_continuation_first(self):
        self.assert_refused([" 6373840:\t06 07 08 "])

    def test_continuation_not_tiling(self):
        lines = list(SYNTHETIC)
        lines[-2] = " 6373850:\t06 07 08 "
        self.assert_refused(lines)

    def test_no_instruction(self):
        self.assert_refused([])
        self.assert_refused(["", "Disassembly of section .text:"])

    def test_non_exact_input(self):
        self.assert_refused(" 6373840:\tc3\tret")
        self.assert_refused([123])
        self.assert_refused([" 6373840:\tc3\tret\n"])


if __name__ == "__main__":
    unittest.main()
