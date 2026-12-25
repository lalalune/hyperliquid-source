#!/usr/bin/env python3
"""strict_lines hardening tests for node115_lu_opt_groups31_35_leaves.

Positive controls first (stored exhibits count exactly as records.json,
synthetic header/label/continuation exhibit), then refusal of every
malformed shape that the old bare STRICT_RE sum silently dropped or
miscounted. Standalone: python3 this file. No binary is executed.
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-opt-groups31-35-leaves")

_spec = importlib.util.spec_from_file_location(
    "groups31_35", os.path.join(
        ROOT, "tools", "node115_lu_opt_groups31_35_leaves.py"))
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

PASS = 0
FAIL = 0


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def count_of(text):
    fd, path = tempfile.mkstemp(suffix=".objdump.txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        return tool.strict_lines(path)
    finally:
        os.unlink(path)


def refuses(text, msg):
    try:
        got = count_of(text)
    except ValueError:
        check(True, msg)
    else:
        check(False, "%s (counted %d instead of refusing)" % (msg, got))


GOOD = (
    "Disassembly of section .text:\n"
    "0000000000001000 <leaf>:\n"
    " 1000:\tf3 0f 1e fa          \tendbr64\n"
    " 1004:\t48 83 ec 18          \tsub    $0x18,%rsp\n"
    " 1008:\t00 00 \n"
    " 100a:\tc3                   \tret\n"
)


def main():
    # Positive controls: every stored exhibit matches records.json.
    with open(os.path.join(PACKET, "records.json")) as f:
        rec = json.load(f)
    total = 0
    for e in rec["exhibits"]:
        got = tool.strict_lines(os.path.join(PACKET, e["objdump"]))
        total += got
        check(got == e["strict_instructions"],
              "%s counts %d != records %d"
              % (e["name"], got, e["strict_instructions"]))
    check(total == 192, "exhibit total %d != 192" % total)
    check(count_of(GOOD) == 3, "synthetic exhibit with continuation row")
    check(count_of("\npath/hl-node:     file format elf64-x86-64\n\n"
                   + GOOD) == 3, "blank + file-format header lines")

    # Refusals: each of these verified silently under the old sum.
    refuses(GOOD + "GARBAGE LINE\n", "trailing garbage refused")
    refuses("GARBAGE LINE\n" + GOOD, "leading garbage refused")
    refuses(GOOD + "\n", "late blank line refused")
    refuses(GOOD + "0000000000002000 <other>:\n", "late label refused")
    refuses(GOOD.replace("endbr64", "endbr64") + "   \n",
            "whitespace-only line refused")
    refuses(GOOD.replace("f3 0f 1e fa", "f"),
            "odd-nibble byte column refused")
    refuses(GOOD.replace("f3 0f", "f3 zz"), "non-hex byte refused")
    refuses(GOOD.replace("f3 0f", "F3 0F"), "uppercase bytes refused")
    refuses(GOOD.replace("f3 0f", "f3  0f"),
            "double-spaced byte column refused")
    refuses(GOOD.replace("\tendbr64", " endbr64"),
            "missing tab before mnemonic refused")
    refuses(GOOD.replace("\tendbr64", "\tENDBR64"),
            "uppercase mnemonic refused")
    refuses(GOOD.replace(" 1004:", " 1005:"), "address gap refused")
    refuses(GOOD.replace(" 1004:", " 1000:"), "address repeat refused")
    lines = GOOD.splitlines()
    lines[2], lines[3] = lines[3], lines[2]
    refuses("\n".join(lines) + "\n", "reordered rows refused")
    refuses(GOOD.replace(" 1008:", " 1009:"),
            "continuation address gap refused")
    refuses("Disassembly of section .text:\n", "no instructions refused")
    refuses("", "empty exhibit refused")
    refuses(GOOD.splitlines()[0] + "\n 1000:\t00 00 \n",
            "continuation before instruction refused")

    print("%d PASS, %d FAIL" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
