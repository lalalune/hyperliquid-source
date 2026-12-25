#!/usr/bin/env python3
"""strict_lines hardening tests for node115_lu_opt_groups21_25_leaves.py.

Positive controls first (stored exhibits count exactly as
records.json), then refusal of malformed shapes the old bare
STRICT_RE filter silently dropped or miscounted. Standalone:
python3 this file. No binary is executed.
"""

import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
PASS = 0
FAIL = 0


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def load(name):
    spec = importlib.util.spec_from_file_location(
        name[:-3], os.path.join(ROOT, "tools", name))
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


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


def battery(tool):
    """Synthetic positive control + refusal battery on the validator."""
    check(len(tool.validated_strict_lines(GOOD, "test")) == 3,
          "synthetic header/label/continuation exhibit counts 3")

    def refuses(lines, msg):
        try:
            got = tool.validated_strict_lines(lines, "test")
        except ValueError:
            check(True, msg)
        else:
            check(False, "%s (kept %d rows)" % (msg, len(got)))

    refuses(["GARBAGE LINE"] + GOOD, "leading garbage refused")
    refuses(GOOD + ["GARBAGE LINE"], "trailing garbage refused")
    refuses(GOOD + ["", ""], "late blank lines refused")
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
    refuses([], "empty exhibit refused")
    refuses(["Disassembly of section .text:", " 1000:\t00 00 "],
            "continuation before instruction refused")


def finish():
    print("%d PASS, %d FAIL" % (PASS, FAIL))
    return 1 if FAIL else 0

TOOL = "node115_lu_opt_groups21_25_leaves.py"
SLUG = "RE-001-node115-lu-opt-groups21-25-leaves"
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)


class FakeRun:
    def __init__(self, stdout, returncode=0):
        self.stdout = stdout
        self.returncode = returncode


def main():
    tool = load(TOOL)
    with open(os.path.join(PACKET, "records.json")) as f:
        rec = json.load(f)
    total = 0
    for e in rec["exhibits"]:
        with open(os.path.join(PACKET, e["objdump"])) as f:
            text = f.read()
        tool.run = lambda argv, text=text: FakeRun(text)
        got = tool.strict_lines(e["start"], e["end"])
        total += len(got)
        check(len(got) == e["strict_instructions"],
              "%s counts %d != records %d"
              % (e["name"], len(got), e["strict_instructions"]))
        before = len(tool.failures)
        tool.run = lambda argv, text=text: FakeRun(text + "GARBAGE LINE\n")
        got = tool.strict_lines(e["start"], e["end"])
        check(got == [] and len(tool.failures) == before + 1,
              "%s trailing garbage recorded as failure" % e["name"])
    check(total == sum(e["strict_instructions"] for e in rec["exhibits"]),
          "exhibit total matches records")
    before = len(tool.failures)
    tool.run = lambda argv: FakeRun("", returncode=1)
    check(tool.strict_lines(0x1000, 0x1010) == []
          and len(tool.failures) == before + 1,
          "failed objdump run recorded as failure")
    battery(tool)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
