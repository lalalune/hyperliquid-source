#!/usr/bin/env python3
"""Unit tests for strict_lines in node115_lu_opt_groups26_30_leaves.py.

Run: python3 tests/test_node115_lu_opt_groups26_30_leaves_strict_lines.py
A malformed objdump exhibit line must raise instead of being silently
dropped from the strict-instruction count; known header, label and
byte-continuation lines stay allowed (positive controls).
"""
import importlib.util
import os
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "verifier", os.path.join(ROOT, "tools", "node115_lu_opt_groups26_30_leaves.py"))
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)
strict_lines = verifier.strict_lines

PASS = 0
FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("ok -", name)
    else:
        FAIL += 1
        print("NOT OK -", name)


def count_of(text):
    with tempfile.NamedTemporaryFile(
            "w", suffix=".objdump.txt", delete=False) as f:
        f.write(text)
        path = f.name
    try:
        return strict_lines(path)
    finally:
        os.unlink(path)


def refuses(text):
    try:
        count_of(text)
    except ValueError:
        return True
    return False


INSN = " 6371620:\tf3 0f 1e fa          \tendbr64\n"
INSN2 = " 6371624:\t55                   \tpush   %rbp\n"

# Positive controls: every legitimate exhibit shape still counts.
check("two instructions count as two", count_of(INSN + INSN2) == 2)
check("empty exhibit counts zero", count_of("") == 0)
check("blank lines allowed", count_of("\n" + INSN + "\n") == 1)
check("file-format header allowed", count_of(
    "artifacts/node/115/hl-node:     file format elf64-x86-64\n"
    + INSN) == 1)
check("section banner allowed", count_of(
    "Disassembly of section .text:\n" + INSN) == 1)
check("symbol label allowed", count_of(
    "0000000006371620 <_ZNKSt5ctypeIcE8do_widenEc@@Base+0x6291f0>:\n"
    + INSN) == 1)
check("two-byte continuation allowed",
      count_of(INSN + " 637162f:\t00 00 \n") == 1)
check("three-byte continuation allowed",
      count_of(INSN + " 637193d:\t00 00 00 \n") == 1)
check("full exhibit shape counts instructions only", count_of(
    "\nartifacts/node/115/hl-node:     file format elf64-x86-64\n\n\n"
    "Disassembly of section .text:\n\n"
    "0000000006371620 <sym@@Base+0x10>:\n" + INSN + INSN2
    + " 637162f:\t00 00 \n") == 2)
check("last line without newline counts",
      count_of(INSN.rstrip("\n")) == 1)

# Malformed lines must be refused, not silently dropped.
check("garbage line refused", refuses(INSN + "garbage\n"))
check("truncated instruction refused",
      refuses(" 6371620:\tf3 0f\n"))
check("uppercase mnemonic refused",
      refuses(" 6371620:\tf3 0f 1e fa\tENDBR64\n"))
check("uppercase address refused",
      refuses(" 637162A:\tf3 0f 1e fa\tendbr64\n"))
check("missing tab refused",
      refuses(" 6371620: f3 0f 1e fa endbr64\n"))
check("bad hex byte refused",
      refuses(" 6371620:\tzz 0f\tendbr64\n"))
check("label without colon refused",
      refuses("0000000006371620 <sym>\n" + INSN))
check("wrong file format refused", refuses(
    "artifacts/node/115/hl-node:     file format elf32-i386\n" + INSN))
check("banner without colon refused",
      refuses("Disassembly of section .text\n" + INSN))
check("junk before address refused",
      refuses("x" + INSN))
check("continuation with bad byte refused",
      refuses(INSN + " 637162f:\t00 zz \n"))
check("whitespace-only line refused", refuses(INSN + "   \n"))

# The error must locate the malformed line.
try:
    count_of(INSN + INSN2 + "garbage\n")
    check("error names line number", False)
except ValueError as e:
    check("error names line number", ":3:" in str(e))

print("%d PASS, %d FAIL" % (PASS, FAIL))
raise SystemExit(0 if FAIL == 0 else 1)
