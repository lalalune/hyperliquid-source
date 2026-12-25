#!/usr/bin/env python3
"""strict_lines hardening tests for node115_lu_opt_groups47_51_53_54_55_leaves.

Positive controls first (stored exhibits count exactly as records.json,
synthetic header/label/continuation output), then refusal of every
malformed shape the old bare STRICT_RE filter silently dropped or
miscounted. Standalone: python3 this file. No binary is executed.
"""
import importlib.util
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items", "RE-001-node115-lu-opt-groups47-51-53-54-55-leaves")
_spec = importlib.util.spec_from_file_location(
    "groups47_51_53_54_55", os.path.join(ROOT, "tools", "node115_lu_opt_groups47_51_53_54_55_leaves.py"))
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
        check(False, "%s (kept %d rows instead of refusing)" % (msg, len(got)))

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
    with open(os.path.join(PACKET, "records.json")) as f:
        rec = json.load(f)
    total = 0
    for e in rec["exhibits"]:
        obj = e.get("objdump") or (e["name"] + ".objdump.txt")
        want = e.get("strict_instructions", e.get("strict"))
        with open(os.path.join(PACKET, obj)) as f:
            lines = f.read().splitlines()
        got = len(tool.validated_strict_lines(lines, obj))
        total += got
        check(got == want, "%s counts %d != records %d" % (e["name"], got, want))
    check(total == 402, "exhibit total %d != 402" % total)
    check(len(tool.validated_strict_lines(GOOD, "test")) == 3,
          "synthetic output with continuation row")
    refuses(GOOD + ["GARBAGE LINE"], "trailing garbage refused")
    refuses(["GARBAGE LINE"] + GOOD, "leading garbage refused")
    refuses(GOOD + [""], "late blank line refused")
    refuses(GOOD + ["0000000000002000 <other>:"], "late label refused")
    refuses(GOOD + ["   "], "whitespace-only line refused")
    refuses([l.replace("f3 0f 1e fa", "f") for l in GOOD],
            "odd-nibble byte column refused")
    refuses([l.replace("f3 0f", "f3 zz") for l in GOOD], "non-hex byte refused")
    refuses([l.replace("f3 0f", "F3 0F") for l in GOOD], "uppercase bytes refused")
    refuses([l.replace("f3 0f", "f3  0f") for l in GOOD],
            "double-spaced byte column refused")
    refuses([l.replace("\tendbr64", " endbr64") for l in GOOD],
            "missing tab before mnemonic refused")
    refuses([l.replace("\tendbr64", "\tENDBR64") for l in GOOD],
            "uppercase mnemonic refused")
    refuses([l.replace(" 1004:", " 1005:") for l in GOOD], "address gap refused")
    refuses([l.replace(" 1004:", " 1000:") for l in GOOD], "address repeat refused")
    swapped = list(GOOD)
    swapped[6], swapped[7] = swapped[7], swapped[6]
    refuses(swapped, "reordered rows refused")
    refuses([l.replace(" 1008:", " 1009:") for l in GOOD],
            "continuation address gap refused")
    refuses(["Disassembly of section .text:"], "no instructions refused")
    refuses([], "empty output refused")
    refuses(["Disassembly of section .text:", " 1000:\t00 00 "],
            "continuation before instruction refused")

    # strict_lines(path) itself counts stored exhibits and refuses a
    # corrupted copy instead of silently dropping the garbage line.
    first = rec["exhibits"][0]
    obj = first.get("objdump") or (first["name"] + ".objdump.txt")
    want = first.get("strict_instructions", first.get("strict"))
    check(tool.strict_lines(os.path.join(PACKET, obj)) == want,
          "strict_lines stored exhibit")
    with tempfile.NamedTemporaryFile("w", suffix=".objdump.txt",
                                     delete=False) as tf:
        with open(os.path.join(PACKET, obj)) as f:
            tf.write(f.read())
        tf.write("GARBAGE LINE\n")
        bad_path = tf.name
    try:
        tool.strict_lines(bad_path)
    except ValueError:
        check(True, "strict_lines corrupted exhibit refused")
    else:
        check(False, "strict_lines corrupted exhibit refused")
    finally:
        os.unlink(bad_path)

    print("%d PASS, %d FAIL" % (PASS, FAIL))
    return 1 if FAIL else 0

if __name__ == "__main__":
    sys.exit(main())
