#!/usr/bin/env python3
"""strict_lines hardening tests for lockwait.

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

CASES = [
    ("node115_lockwait_caller_1site_resolver_fixed.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed", "lockwait_caller_1site_resolver_fixed.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_100.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-100", "lockwait_caller_1site_resolver_fixed_100.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_138.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-138", "lockwait_caller_1site_resolver_fixed_138.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_140.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-140", "lockwait_caller_1site_resolver_fixed_140.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_178.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-178", "lockwait_caller_1site_resolver_fixed_178.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_180.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-180", "lockwait_caller_1site_resolver_fixed_180.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_1b8.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-1b8", "lockwait_caller_1site_resolver_fixed_1b8.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_1c0.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-1c0", "lockwait_caller_1site_resolver_fixed_1c0.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_1f8.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-1f8", "lockwait_caller_1site_resolver_fixed_1f8.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_200.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-200", "lockwait_caller_1site_resolver_fixed_200.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_238.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-238", "lockwait_caller_1site_resolver_fixed_238.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_240.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-240", "lockwait_caller_1site_resolver_fixed_240.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_278.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-278", "lockwait_caller_1site_resolver_fixed_278.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_280.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-280", "lockwait_caller_1site_resolver_fixed_280.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_2b8.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-2b8", "lockwait_caller_1site_resolver_fixed_2b8.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_2c0.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-2c0", "lockwait_caller_1site_resolver_fixed_2c0.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_2f8.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-2f8", "lockwait_caller_1site_resolver_fixed_2f8.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_300.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-300", "lockwait_caller_1site_resolver_fixed_300.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_fixed_338.py", "RE-001-node115-lockwait-caller-1site-resolver-fixed-338", "lockwait_caller_1site_resolver_fixed_338.objdump.txt", 187),
    ("node115_lockwait_caller_1site_resolver_noloader_dead_duff_q28.py", "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff-q28", "lockwait_caller_1site_resolver_noloader_dead_duff_q28.objdump.txt", 185),
    ("node115_lockwait_caller_1site_resolver_noloader_dead_duff_q30.py", "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff-q30", "lockwait_caller_1site_resolver_noloader_dead_duff_q30.objdump.txt", 185),
    ("node115_lockwait_caller_1site_resolver_noloader_dead_duff_q38.py", "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff-q38", "lockwait_caller_1site_resolver_noloader_dead_duff_q38.objdump.txt", 185),
    ("node115_lockwait_caller_1site_resolver_noloader_dead_duff_q40.py", "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff-q40", "lockwait_caller_1site_resolver_noloader_dead_duff_q40.objdump.txt", 185),
    ("node115_lockwait_caller_1site_resolver_noloader_dead_duff_q48.py", "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff-q48", "lockwait_caller_1site_resolver_noloader_dead_duff_q48.objdump.txt", 185),
    ("node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py", "RE-001-node115-lockwait-caller-1site-resolver-noloader-dead-duff-q50x18", "lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.objdump.txt", 186),
    ("node115_lockwait_caller_1site_thunk.py", "RE-001-node115-lockwait-caller-1site-thunk", "lockwait_caller_1site_thunk.objdump.txt", 213),
]


def main():
    first = None
    for name, slug, objdump, expected in CASES:
        tool = load(name)
        if first is None:
            first = tool
        with open(os.path.join(ROOT, "research", "work-items", slug,
                               objdump)) as f:
            text = f.read()
        check(len(tool.strict_lines(text, objdump)) == expected,
              "%s stored exhibit counts %d" % (name, expected))
        try:
            tool.strict_lines(text + "GARBAGE LINE\n", objdump)
        except ValueError:
            check(True, "%s trailing garbage refused" % name)
        else:
            check(False, "%s trailing garbage refused" % name)
    battery(first)
    return finish()


if __name__ == "__main__":
    sys.exit(main())
