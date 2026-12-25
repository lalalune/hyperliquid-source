#!/usr/bin/env python3
"""strict_count hardening tests for node115_tls_state_continue.py.

Positive controls first (stored exhibits count exactly as
records.json, synthetic header/label/continuation output), then
refusal of malformed shapes the old bare STRICT_RE sum silently
dropped or miscounted. Standalone: python3 this file. No binary is
executed.
"""
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items", "RE-001-node115-lu-tls-state-continue")
_spec = importlib.util.spec_from_file_location(
    "tls_state_continue", os.path.join(ROOT, "tools", "node115_tls_state_continue.py"))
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

def refuses(text, msg):
    try:
        got = tool.strict_count(text, "test")
    except ValueError:
        check(True, msg)
    else:
        check(False, "%s (counted %d instead of refusing)" % (msg, got))

GOOD = "\n".join([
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
])

def main():
    with open(os.path.join(PACKET, "records.json")) as f:
        rec = json.load(f)
    total = 0
    for e in rec["exhibits"]:
        with open(os.path.join(PACKET, e["name"] + ".objdump.txt")) as f:
            text = f.read()
        got = tool.strict_count(text, e["name"])
        total += got
        check(got == e["strict"],
              "%s counts %d != records %d" % (e["name"], got, e["strict"]))
        refuses(text + "GARBAGE LINE\n",
                "%s trailing garbage refused" % e["name"])
    check(total == sum(e["strict"] for e in rec["exhibits"]),
          "exhibit total matches records")
    check(tool.strict_count(GOOD, "test") == 3,
          "synthetic output with continuation row")
    refuses("GARBAGE LINE\n" + GOOD, "leading garbage refused")
    refuses(GOOD + "\n\n", "late blank line refused")
    refuses(GOOD + "\n0000000000002000 <other>:", "late label refused")
    refuses(GOOD + "\n   ", "whitespace-only line refused")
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
    refuses(GOOD.replace(" 1008:", " 1009:"),
            "continuation address gap refused")
    refuses("Disassembly of section .text:", "no instructions refused")
    refuses("", "empty output refused")
    print("%d PASS, %d FAIL" % (PASS, FAIL))
    return 1 if FAIL else 0

if __name__ == "__main__":
    sys.exit(main())
