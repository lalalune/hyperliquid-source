"""Strict exhibit-line tests for node115-lockwait-caller.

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

MODULES = ['node115_lockwait_caller_1site_resolver_fixed', 'node115_lockwait_caller_1site_resolver_fixed_100', 'node115_lockwait_caller_1site_resolver_fixed_138', 'node115_lockwait_caller_1site_resolver_fixed_140', 'node115_lockwait_caller_1site_resolver_fixed_178', 'node115_lockwait_caller_1site_resolver_fixed_180', 'node115_lockwait_caller_1site_resolver_fixed_1b8', 'node115_lockwait_caller_1site_resolver_fixed_1c0', 'node115_lockwait_caller_1site_resolver_fixed_1f8', 'node115_lockwait_caller_1site_resolver_fixed_200', 'node115_lockwait_caller_1site_resolver_fixed_238', 'node115_lockwait_caller_1site_resolver_fixed_240', 'node115_lockwait_caller_1site_resolver_fixed_278', 'node115_lockwait_caller_1site_resolver_fixed_280', 'node115_lockwait_caller_1site_resolver_fixed_2b8', 'node115_lockwait_caller_1site_resolver_fixed_2c0', 'node115_lockwait_caller_1site_resolver_fixed_2f8', 'node115_lockwait_caller_1site_resolver_fixed_300', 'node115_lockwait_caller_1site_resolver_fixed_338', 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q28', 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q30', 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q38', 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q40', 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q48', 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18', 'node115_lockwait_caller_1site_thunk']

GOOD = ['', 'artifacts/node/115/hl-node:     file format elf64-x86-64', '', 'Disassembly of section .text:', '', '0000000006370720 <some_symbol@@Base+0x10>:', ' 6370720:\tf3 0f 1e fa          \tendbr64', ' 6370724:\t55                   \tpush   %rbp', ' 6370725:\t48 89 e5             \tmov    %rsp,%rbp', ' 6370728:\t48 b8 01 02 03 04 05 \tmovabs $0x60504030201,%rax', ' 637072f:\t06 00 ', ' 6370731:\tc3                   \tret']
GOOD_STRICT = 5
BAD = ['garbage line that is not objdump output', ' 6370732:\tzz zz                \tmov    %rax,%rbx', ' 6370732:\tabc                  \tmov    %rax,%rbx', ' 6370732:\t48 89 d8             \t!!!', ' 6370732:\t48 89 d8             \tMOV    %rax,%rbx', '6370732 48 89 d8 mov %rax,%rbx', 'not-an-address:\t48 89 d8             \tmov    %rax,%rbx', ' 6370732:\t48 89 d8             mov    %rax,%rbx', 'Disassembly of section .text', ' 6370732:\t48 89 d8             \t']
CONTINUATION = " 6370732:\t48 89 08 "


def load(name):
    return importlib.import_module(name)


class StrictLinesTests(unittest.TestCase):
    def call_strict(self, mod, lines):
        """Return the strict count for `lines` via the public API."""
        kind = 'text_lines'
        if kind == "text_lines":
            return len(mod.strict_lines("\n".join(lines)))
        if kind == "text_count":
            return mod.strict_count("\n".join(lines))
        if kind in ("lines_count", "inline_groups61", "inline_value",
                    "inline_workers"):
            return mod.strict_count(lines)
        if kind in ("lu_path", "path_count"):
            fn = mod.strict_lines if kind == "lu_path" else mod.strict_count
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
            orig_run = mod.run
            mod.run = lambda cmd: R()
            try:
                return len(mod.strict_lines(0x6370720, 0x6370732))
            finally:
                mod.run = orig_run
        raise AssertionError(kind)

    def test_well_formed_exhibit_counts_as_before(self):
        for name in MODULES:
            with self.subTest(module=name):
                self.assertEqual(self.call_strict(load(name), GOOD),
                                 GOOD_STRICT)

    def test_empty_and_headers_only_count_zero(self):
        for name in MODULES:
            with self.subTest(module=name):
                self.assertEqual(self.call_strict(load(name), []), 0)
                self.assertEqual(
                    self.call_strict(load(name), GOOD[:6]), 0)

    def test_continuation_row_is_not_strict_but_accepted(self):
        for name in MODULES:
            with self.subTest(module=name):
                self.assertEqual(
                    self.call_strict(load(name),
                                     GOOD + [CONTINUATION]),
                    GOOD_STRICT)

    def test_each_malformed_line_is_refused(self):
        for name in MODULES:
            mod = load(name)
            for bad in BAD:
                with self.subTest(module=name, bad=bad):
                    with self.assertRaises(ValueError):
                        self.call_strict(mod, GOOD + [bad])

    def test_malformed_line_anywhere_is_refused(self):
        for name in MODULES:
            mod = load(name)
            for pos in (0, 3, len(GOOD)):
                lines = GOOD[:pos] + [BAD[0]] + GOOD[pos:]
                with self.subTest(module=name, pos=pos):
                    with self.assertRaises(ValueError):
                        self.call_strict(mod, lines)

    def test_validator_accepts_contents_header(self):
        for name in MODULES:
            with self.subTest(module=name):
                self.assertEqual(
                    self.call_strict(
                        load(name),
                        ["Contents of section .data.rel.ro:"] + GOOD),
                    GOOD_STRICT)


if __name__ == "__main__":
    unittest.main()
