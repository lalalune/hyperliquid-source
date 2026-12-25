"""Strict exhibit-line tests for node115-lu-opt-groups47-51-53-54-55-leaves.

The strict counter/filter used to keep only lines matching a loose
pattern and silently drop everything else, so appending a malformed
line to an exhibit left the strict count unchanged. These tests pin
the hardened behaviour: well-formed objdump output (headers, label,
instruction rows, byte-continuation rows) counts exactly as before,
and any malformed line is refused with ValueError.
"""
import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

MODULE = 'node115_lu_opt_groups47_51_53_54_55_leaves'
GOOD = ['', 'artifacts/node/115/hl-node:     file format elf64-x86-64', '', 'Disassembly of section .text:', '', '0000000006370720 <some_symbol@@Base+0x10>:', ' 6370720:\tf3 0f 1e fa          \tendbr64', ' 6370724:\t55                   \tpush   %rbp', ' 6370725:\t48 89 e5             \tmov    %rsp,%rbp', ' 6370728:\t48 b8 01 02 03 04 05 \tmovabs $0x60504030201,%rax', ' 637072f:\t06 00 ', ' 6370731:\tc3                   \tret']
GOOD_STRICT = 5
BAD = ['garbage line that is not objdump output', ' 6370732:\tzz zz                \tmov    %rax,%rbx', ' 6370732:\tabc                  \tmov    %rax,%rbx', ' 6370732:\t48 89 d8             \t!!!', ' 6370732:\t48 89 d8             \tMOV    %rax,%rbx', '6370732 48 89 d8 mov %rax,%rbx', 'not-an-address:\t48 89 d8             \tmov    %rax,%rbx', ' 6370732:\t48 89 d8             mov    %rax,%rbx', 'Disassembly of section .text', ' 6370732:\t48 89 d8             \t']
CONTINUATION = " 6370732:\t48 89 08 "


class StrictLinesTests(unittest.TestCase):
    def setUp(self):
        self.mod = importlib.import_module(MODULE)

    def call_strict(self, lines):
        kind = 'lu_path'
        if kind in ("inline_groups61", "inline_value", "inline_workers",
                    "lines_count"):
            return self.mod.strict_count(lines)
        if kind == "text_count":
            return self.mod.strict_count("\n".join(lines) + "\n")
        if kind in ("lu_path", "path_count"):
            fn = self.mod.strict_lines if kind == "lu_path" else self.mod.strict_count
            with tempfile.NamedTemporaryFile(
                    "w", suffix=".objdump.txt", delete=False) as f:
                f.write("\n".join(lines) + "\n")
                path = f.name
            try:
                return fn(path)
            finally:
                os.unlink(path)
        if kind == "lu_range":
            class R:
                returncode = 0
                stdout = "\n".join(lines) + "\n"
            orig_run = self.mod.run
            self.mod.run = lambda cmd: R()
            try:
                return len(self.mod.strict_lines(0x6370720, 0x6370732))
            finally:
                self.mod.run = orig_run
        raise AssertionError(kind)

    def test_well_formed_exhibit_counts_as_before(self):
        self.assertEqual(self.call_strict(GOOD), GOOD_STRICT)

    def test_empty_and_headers_only_count_zero(self):
        self.assertEqual(self.call_strict([]), 0)
        self.assertEqual(self.call_strict(GOOD[:6]), 0)

    def test_continuation_row_accepted_not_counted(self):
        self.assertEqual(self.call_strict(GOOD + [CONTINUATION]), GOOD_STRICT)

    def test_contents_header_accepted(self):
        self.assertEqual(
            self.call_strict(["Contents of section .rodata:"] + GOOD),
            GOOD_STRICT)

    def test_each_malformed_line_is_refused(self):
        for bad in BAD:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.call_strict(GOOD + [bad])

    def test_malformed_line_anywhere_is_refused(self):
        for pos in (0, len(GOOD) // 2, len(GOOD)):
            with self.subTest(pos=pos):
                with self.assertRaises(ValueError):
                    self.call_strict(GOOD[:pos] + [BAD[0]] + GOOD[pos:])


if __name__ == "__main__":
    unittest.main()
