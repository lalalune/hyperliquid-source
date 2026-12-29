#!/usr/bin/env python3
"""How far are the compiled candidates in objects/ from their functions of node #115?

  compare.py [--check]   compare with results.json and run the controls
  compare.py --write     write results.json

Needs capstone. The node binary and the objects are read as data and never run or linked.
"""
import difflib
import json
import re
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools").is_dir() and (p / "research").is_dir())
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402


def need(ok, why):
    if not ok:
        raise AssertionError(why)


def instructions(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = [(i.mnemonic, i.op_str) for i in md.disasm(code, 0)]
    need(sum(i.size for i in md.disasm(code, 0)) == len(code), "decoding")
    return rows


def plain(rows):
    """Branch and call targets, rip offsets out; `nop` (alignment only) dropped."""
    out = []
    for name, args in rows:
        if name == "nop":
            continue
        args = re.sub(r"rip [+-] 0x[0-9a-f]+", "rip", args)
        out.append((name, "X" if re.fullmatch(r"0x[0-9a-f]+", args) else args))
    return out


def slots(rows):
    """The same, and stack slots without their offset."""
    return [(name, re.sub(r"\[rsp(?: \+ (?:0x[0-9a-f]+|\d+))?\]", "[slot]", args)) for name, args in rows]


def differ(a, b):
    """Instructions of a without an equal one in b, and the other way round."""
    same = sum(m.size for m in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())
    return [len(a) - same, len(b) - same]


def find(path, pattern):
    obj = unwind.Object(path.read_bytes())
    hits = [(names, section, at, size) for names, section, at, size in obj.functions() if re.search(pattern, names[0])]
    need(len(hits) == 1, f"{path.name}: {len(hits)} functions for {pattern}")
    return obj, *hits[0][1:]


def judge(image, case):
    start = int(case["node"], 16)
    target = image.body(start, image.fdes[start]["end"] - start)
    obj, section, at, size = find(HERE / "objects" / case["object"], case["symbol"])
    code, fields = obj.body(section, at, size)
    a, b = plain(instructions(target)), plain(instructions(code))
    return {"node": case["node"], "node_bytes": len(target), "built_bytes": size, "equal": bool(unwind.same_code(code, fields, target)),
            "instructions": [len(a), len(b)], "different": differ(a, b), "different_without_slots": differ(slots(a), slots(b))}


def main():
    image = unwind.load_target()
    cases = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    rows = [judge(image, case) for case in cases]
    text = json.dumps(rows, indent=1) + "\n"
    if "--write" in sys.argv:
        (HERE / "results.json").write_text(text, encoding="utf-8")
    need((HERE / "results.json").read_text(encoding="utf-8") == text, "results.json differs")
    for case, row in zip(cases, rows):
        state = "EQUAL outside its relocation fields" if row["equal"] else \
            f"NOT equal: {row['different'][0]} of {row['instructions'][0]} node and {row['different'][1]} of {row['instructions'][1]} built instructions differ"\
            f" ({row['different_without_slots'][0]}/{row['different_without_slots'][1]} without stack offsets)"
        print(f"{row['node']} {case['name']}: {row['node_bytes']} bytes, built {row['built_bytes']}; {state}")
    rejected = 0
    for case in cases:  # every candidate against every other node function
        for other in cases:
            if other["node"] != case["node"]:
                need(not judge(image, {**case, "node": other["node"]})["equal"], "a wrong pair was accepted")
                rejected += 1
    for case, row in zip(cases, rows):  # an equal body with one changed byte
        if row["equal"]:
            start = int(case["node"], 16)
            target = image.body(start, row["node_bytes"])
            obj, section, at, size = find(HERE / "objects" / case["object"], case["symbol"])
            code, fields = obj.body(section, at, size)
            masked = {i for first, width in fields for i in range(first, first + width)}
            for i in range(size):
                if i not in masked:
                    bad = bytearray(code)
                    bad[i] ^= 1
                    need(not unwind.same_code(bytes(bad), fields, target), f"changed byte {i} was accepted")
                    rejected += 1
    print(f"{rejected} controls rejected")


if __name__ == "__main__":
    main()
