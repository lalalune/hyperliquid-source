#!/usr/bin/env python3
"""strict_lines refusal tests for node115_lu_opt_hpa_leaves_bin_tails.

Positive controls first: every stored exhibit still counts exactly as
records.json says, and a synthetic header/label/continuation exhibit
counts its instruction rows only.  Then malformed lines that the old
bare STRICT_RE sum silently dropped must raise ValueError.
"""
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-opt-hpa-leaves-bin-tails")

spec = importlib.util.spec_from_file_location(
    "hpa_tool", os.path.join(
        ROOT, "tools", "node115_lu_opt_hpa_leaves_bin_tails.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
count_of = tool.strict_count

HEADER = [
    "",
    "artifacts/node/115/hl-node:     file format elf64-x86-64",
    "",
    "",
    "Disassembly of section .text:",
    "",
    "0000000000001000 <leaf>:",
]
INSNS = [
    " 1000:\tf3 0f 1e fa          \tendbr64",
    " 1004:\t55                   \tpush   %rbp",
    " 1005:\t48 89 e5             \tmov    %rsp,%rbp",
    " 1008:\t00 00 ",
    " 100a:\tc3                   \tret",
]

passed = 0


def ok(cond, label):
    global passed
    assert cond, label
    passed += 1
    print("PASS", label)

rec = json.load(open(os.path.join(PACKET, "records.json")))
total = 0
for e in rec["exhibits"]:
    lines = open(os.path.join(PACKET, e["objdump"])).read().splitlines()
    got = count_of(lines)
    ok(got == e["strict_instructions"],
       "stored exhibit %s counts %d" % (e["objdump"], got))
    total += got
ok(total == rec["total_strict_instructions"],
   "stored exhibits total %d" % total)
ok(count_of(HEADER + INSNS) == 4, "synthetic exhibit counts 4")
ok(count_of(INSNS) == 4, "headerless exhibit counts 4")

def refused(lines, label):
    try:
        count_of(lines)
    except ValueError:
        ok(True, label)
        return
    ok(False, label + " (not refused)")


refused(HEADER + INSNS + ["garbage"], "trailing garbage refused")
refused(HEADER + ["garbage"] + INSNS, "garbage before instructions refused")
refused(HEADER + INSNS + [""], "blank line after instructions refused")
refused(HEADER + INSNS + ["000000000000100b <other>:"], "late label refused")
refused([" 1000:\tf\tret"], "odd-nibble byte column refused")
refused([" 1000:\tzz \tret"], "non-hex byte column refused")
refused([" 1000: c3 \tret"], "missing tab refused")
refused([" 1000:\tC3 \tRET"], "uppercase row refused")
ok(count_of([" 1000:\tc3 "]) == 0, "continuation row not counted")
refused(HEADER + INSNS[:2] + [" 1009:\tc3 \tret"], "address gap refused")
refused(HEADER + INSNS[:2] + [INSNS[1]], "repeated address refused")
refused(HEADER + [INSNS[1], INSNS[0]], "reordered rows refused")
refused(["   "], "whitespace-only line refused")
refused(["x:     file format elf64-x86-64", " 1000:\tc3 \tret", "junk"],
        "garbage after valid header refused")

print("%d PASS, 0 FAIL" % passed)
