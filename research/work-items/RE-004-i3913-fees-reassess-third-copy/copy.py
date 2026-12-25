#!/usr/bin/env python3
"""Is 0x2bed270 of node #115 a third compiled copy of Exchange::reassess_fees (0x54c7b10, 0x54c6f10)?

  copy.py            compare the bodies and run the controls (also: --check)
  copy.py --write    the same, and write facts.json

Needs capstone. The node binary is read as data and never run.
"""
import json
import re
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools").is_dir() and (p / "research").is_dir())
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402

COPY, TWIN, OTHER = 0x2BED270, 0x54C7B10, 0x54C6F10  # OTHER has the second state layout
# Called copies: (called by COPY, called by TWIN). One address: both call the same function.
CALLS = {
    "binary_search_by of the day map": (0x45547E0, 0x45547E0),
    "14-day volume of the spot state": (0x22F06C0, 0x5B012A0),
    "14-day volume of a perp dex": (0x276D1D0, 0x5B015A0),
    "BTreeMap IntoIter::dying_next of the changes": (0x24432E0, 0x51DCF80),
    "IndexMap::hash of the user map": (0x2B6E540, 0x4EF4560),
    "L1Map::entry of the token ledger": (0x3CD7AA0, 0x3CD7AA0),
    "Entry::or_default of the token ledger": (0x3F14BC0, 0x3F14BC0),
    "L1Map::entry of the collected sums": (0x2DBAF90, 0x4DC0CD0),
    "Entry::or_default of the collected sums": (0x24247B0, 0x4DA6840),
    "drop of the iterator": (0x2C94B90, 0x562F7C0),
}
# Calls without a counterpart: the compiler inlined other parts.
ONLY = {
    COPY: {0x2D55BF0: "changes: search and map in one function", 0x26FE590: "RawTable::find", 0x26F6360: "Entry::or_default of the user map"},
    TWIN: {0x5B33D50: "changes: search", 0x4DBFD70: "changes: map", 0x4EF4CE0: "RefMut::insert_unique, below Entry::or_default"},
}
PLT = 0x63F0A50  # _Unwind_Resume


def need(ok, why):
    if not ok:
        raise AssertionError(why)


def decode(image, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = image.body(start, image.fdes[start]["end"] - start)
    out = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(code, start)]
    need(out and out[-1][0] < start + len(code), "decoding")
    return out


def facts(rows):
    """State offsets (displacements from registers other than rsp and rip), compared constants, direct call targets."""
    offsets, constants, calls = set(), set(), set()
    for _, name, args in rows:
        for base, value in re.findall(r"\[(r\w+)[^\]]*? \+ (0x[0-9a-f]+|\d+)\]", args):
            if base not in ("rsp", "rip"):
                offsets.add(int(value, 0))
        m = re.fullmatch(r"[^\[,]+(?:\[[^\]]*\])?, (-?0x[0-9a-f]+|-?\d+)", args)
        if m and name in ("cmp", "and", "imul", "movabs") and not args.startswith("rsp"):
            constants.add((name, int(m[1], 0)))
        if name == "call" and args.startswith("0x"):
            calls.add(int(args, 16))
    return offsets, constants, calls


def shape(rows):
    """Instructions with the values that depend on the place taken out."""
    start, end = rows[0][0], rows[-1][0]
    out = []
    for _, name, args in rows:
        if re.fullmatch(r"0x[0-9a-f]+", args):
            to = int(args, 16)
            args = f"+{to - start:#x}" if start <= to <= end else "out"
        out.append((name, re.sub(r"rip [+-] 0x[0-9a-f]+", "rip", args)))
    return out


def judge(image, copy, twin, other):
    a, b, c = facts(copy), facts(twin), facts(other)
    need(a[0] <= b[0], f"state offsets that only the copy uses: {sorted(map(hex, a[0] - b[0]))}")
    need(len(a[0] - c[0]) >= 5, "the copy has the layout of 0x54c7b10, not of 0x54c6f10")
    need(a[1] <= b[1], f"constants that only the copy uses: {sorted(a[1] - b[1])}")
    pairs = set(CALLS.values())
    need(a[2] - {PLT} == {p for p, _ in pairs} | set(ONLY[COPY]), "calls of the copy")
    need(b[2] - {PLT} == {q for _, q in pairs} | set(ONLY[TWIN]), "calls of the twin")
    return a, b, c


def main():
    image = unwind.load_target()
    copy, twin, other = (decode(image, v) for v in (COPY, TWIN, OTHER))
    a, b, c = judge(image, copy, twin, other)
    same = {}
    for name, (p, q) in CALLS.items():
        same[name] = "one function" if p == q else "equal instructions" if shape(decode(image, p)) == shape(decode(image, q)) else "other instructions"
    out = {
        "sizes": {hex(v): image.fdes[v]["end"] - v for v in (COPY, TWIN, OTHER)},
        "state_offsets": {"copy": len(a[0]), "twin": len(b[0]), "only_copy": sorted(map(hex, a[0] - b[0])), "only_twin": sorted(map(hex, b[0] - a[0])),
                          "copy_not_in_0x54c6f10": sorted(map(hex, a[0] - c[0]))},
        "constants": {"copy": len(a[1]), "only_copy": sorted(map(list, a[1] - b[1])), "only_twin": sorted(map(list, b[1] - a[1]))},
        "calls": {n: [hex(p), hex(q), same[n]] for n, (p, q) in CALLS.items()},
        "calls_without_counterpart": {hex(k): {hex(x): t for x, t in v.items()} for k, v in ONLY.items()},
    }
    text = json.dumps(out, indent=1) + "\n"
    if "--write" in sys.argv:
        (HERE / "facts.json").write_text(text)
    need((HERE / "facts.json").read_text() == text, "facts.json differs from the node")
    print(f"{COPY:#x} ({out['sizes'][hex(COPY)]} bytes) and {TWIN:#x} ({out['sizes'][hex(TWIN)]}): {len(a[0])} state offsets of the copy, all in the twin; "
          f"{len(a[1])} constants, all in the twin")
    for n, (p, q) in CALLS.items():
        print(f"  {n}: {p:#x} {q:#x} {same[n]}")
    rejected = 0
    for v in (OTHER, 0x5B012A0, 0x3C18260):  # the other layout and two other fees functions in the place of the copy
        try:
            judge(image, decode(image, v), twin, other)
        except AssertionError:
            rejected += 1
    for i, (at, name, args) in enumerate(copy):  # one changed state offset
        m = re.search(r"\[r(?!sp|ip)\w+ \+ (0x[0-9a-f]{3,})\]", args)
        if m:
            bad = list(copy)
            bad[i] = (at, name, args.replace(m[1], hex(int(m[1], 16) + 1)))
            try:
                judge(image, bad, twin, other)
            except AssertionError:
                rejected += 1
            else:
                raise AssertionError(f"a changed offset at {at:#x} was accepted")
    print(f"{rejected} controls rejected")


if __name__ == "__main__":
    main()
