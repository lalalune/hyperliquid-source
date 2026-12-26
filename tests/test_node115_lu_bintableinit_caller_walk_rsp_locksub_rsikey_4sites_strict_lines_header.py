"""Header-placement tests for node115-lu-bintableinit-caller-walk-rsp-locksub-rsikey-4sites.

Header/label lines used to be skipped wherever they appeared, so a
fake header inserted after the instructions left the strict lines
unchanged. These tests pin the hardened behaviour (as sibling tools
in this repo already enforce): headers/labels only before the first
instruction, a continuation row only after an instruction, blank
lines allowed anywhere, well-formed exhibits counted as before.
"""
import importlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites'
GOOD = ['', 'artifacts/node/115/hl-node:     file format elf64-x86-64', '', 'Disassembly of section .text:', '', '0000000006370720 <some_symbol@@Base+0x10>:', ' 6370720:\tf3 0f 1e fa          \tendbr64', ' 6370724:\t55                   \tpush   %rbp', ' 6370725:\t48 89 e5             \tmov    %rsp,%rbp', ' 6370728:\t48 b8 01 02 03 04 05 \tmovabs $0x60504030201,%rax', ' 637072f:\t06 00 ', ' 6370731:\tc3                   \tret']
GOOD_STRICT = 5
FAKE_HEADERS = ['0000000006370732 <fake_symbol>:', 'Disassembly of section .evil:', 'evil:     file format elf64-x86-64']
CONT_FIRST = ' 6370710:\t48 89 08 '
GARBAGE = "garbage line that is not objdump output"


class HeaderPlacementTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def call_strict(self, lines):
        result = self.mod.strict_lines("\n".join(lines) + "\n")
        if isinstance(result, tuple):
            result = result[0]
        return len(result)

    def test_well_formed_exhibit_counts_as_before(self):
        self.assertEqual(self.call_strict(GOOD), GOOD_STRICT)

    def test_empty_and_headers_only_count_zero(self):
        if 'A' == "partial":
            # this parser already refused instruction-free exhibits
            with self.assertRaises(ValueError):
                self.call_strict([])
            with self.assertRaises(ValueError):
                self.call_strict(GOOD[:6])
        else:
            self.assertEqual(self.call_strict([]), 0)
            self.assertEqual(self.call_strict(GOOD[:6]), 0)

    def test_blank_lines_after_instructions_allowed(self):
        self.assertEqual(self.call_strict(GOOD + ["", ""]), GOOD_STRICT)

    def test_fake_header_after_instructions_refused(self):
        for fake in FAKE_HEADERS:
            with self.subTest(fake=fake):
                with self.assertRaises(ValueError):
                    self.call_strict(GOOD + [fake])
                with self.assertRaises(ValueError):
                    self.call_strict(GOOD[:8] + [fake] + GOOD[8:])

    def test_continuation_before_instruction_refused(self):
        with self.assertRaises(ValueError):
            self.call_strict(GOOD[:6] + [CONT_FIRST] + GOOD[6:])

    def test_garbage_line_still_refused(self):
        with self.assertRaises(ValueError):
            self.call_strict(GOOD + [GARBAGE])


if __name__ == "__main__":
    unittest.main()
