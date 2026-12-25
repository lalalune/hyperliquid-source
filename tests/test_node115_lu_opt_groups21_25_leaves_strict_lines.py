#!/usr/bin/env python3
"""strict_lines hardening tests for node115_lu_opt_groups21_25_leaves.

Positive controls first (stored exhibits count exactly as records.json,
synthetic header/label/continuation output), then refusal of every
malformed shape that the old bare STRICT_RE filter silently dropped or
miscounted, plus strict_lines() recording a failure instead of
returning a silently-shortened list. Standalone: python3 this file.
No binary is executed; objdump is stubbed.
"""
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-opt-groups21-25-leaves")

_spec = importlib.util.spec_from_file_location(
    "groups21_25", os.path.join(
        ROOT, "tools", "node115_lu_opt_groups21_25_leaves.py"))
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


def refuses(lines, msg):
    try:
        got = tool.validated_strict_lines(lines, "test")
    except ValueError:
        check(True, msg)
    else:
        check(False, "%s (kept %d rows instead of refusing)"
              % (msg, len(got)))


GOOD = [
    "",
    "artifacts/node/115/hl-node:     file format elf64-x86-64",
    "",
    "Disassembly of section .text:",
    "",
    "0000000000001000 <leaf>:",
    " 1000:\tf3 0f 1e fa          \tendbr64",
    " 1004:\t48 83 ec 18          \tsub    $0x18,%rsp",
    " 1008:\t00 00 ",
    " 100a:\tc3                   \tret",
]


def main():
    # Positive controls: every stored exhibit matches records.json.
    with open(os.path.join(PACKET, "records.json")) as f:
        rec = json.load(f)
    total = 0
    for e in rec["exhibits"]:
        with open(os.path.join(PACKET, e["objdump"])) as f:
            lines = f.read().splitlines()
        got = len(tool.validated_strict_lines(lines, e["objdump"]))
        total += got
        check(got == e["strict_instructions"],
              "%s counts %d != records %d"
              % (e["name"], got, e["strict_instructions"]))
    check(total == rec["total_strict_instructions"] == 624,
          "exhibit total %d != 624" % total)
    check(len(tool.validated_strict_lines(GOOD, "test")) == 3,
          "synthetic output with continuation row")

    # Refusals: each of these was silently dropped/miscounted before.
    refuses(GOOD + ["GARBAGE LINE"], "trailing garbage refused")
    refuses(["GARBAGE LINE"] + GOOD, "leading garbage refused")
    refuses(GOOD + [""], "late blank line refused")
    refuses(GOOD + ["0000000000002000 <other>:"], "late label refused")
    refuses(GOOD + ["   "], "whitespace-only line refused")
    refuses([l.replace("f3 0f 1e fa", "f") for l in GOOD],
            "odd-nibble byte column refused")
    refuses([l.replace("f3 0f", "f3 zz") for l in GOOD],
            "non-hex byte refused")
    refuses([l.replace("f3 0f", "F3 0F") for l in GOOD],
            "uppercase bytes refused")
    refuses([l.replace("f3 0f", "f3  0f") for l in GOOD],
            "double-spaced byte column refused")
    refuses([l.replace("\tendbr64", " endbr64") for l in GOOD],
            "missing tab before mnemonic refused")
    refuses([l.replace("\tendbr64", "\tENDBR64") for l in GOOD],
            "uppercase mnemonic refused")
    refuses([l.replace(" 1004:", " 1005:") for l in GOOD],
            "address gap refused")
    refuses([l.replace(" 1004:", " 1000:") for l in GOOD],
            "address repeat refused")
    swapped = list(GOOD)
    swapped[6], swapped[7] = swapped[7], swapped[6]
    refuses(swapped, "reordered rows refused")
    refuses([l.replace(" 1008:", " 1009:") for l in GOOD],
            "continuation address gap refused")
    refuses(["Disassembly of section .text:"], "no instructions refused")
    refuses([], "empty output refused")
    refuses(["Disassembly of section .text:", " 1000:\t00 00 "],
            "continuation before instruction refused")

    # strict_lines() itself: malformed objdump output and a failed
    # objdump run are recorded failures, not silently short lists.
    class FakeRun:
        def __init__(self, rc, out):
            self.returncode = rc
            self.stdout = out

    real_run = tool.run
    try:
        tool.run = lambda cmd: FakeRun(0, "\n".join(GOOD) + "\n")
        check(len(tool.strict_lines(0x1000, 0x100B)) == 3,
              "strict_lines clean stubbed objdump")
        before = len(tool.failures)
        tool.run = lambda cmd: FakeRun(
            0, "\n".join(GOOD + ["GARBAGE"]) + "\n")
        check(tool.strict_lines(0x1000, 0x100B) == []
              and len(tool.failures) == before + 1,
              "strict_lines malformed output records failure")
        before = len(tool.failures)
        tool.run = lambda cmd: FakeRun(1, "")
        check(tool.strict_lines(0x1000, 0x100B) == []
              and len(tool.failures) == before + 1,
              "strict_lines objdump failure records failure")
    finally:
        tool.run = real_run

    print("%d PASS, %d FAIL" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
