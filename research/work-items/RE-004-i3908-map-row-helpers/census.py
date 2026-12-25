#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x2b92a50 and 0x3703f00 with the node. MIT.

Same options as census.py of RE-004-i3908-fill-summaries, whose file handling is used here.
All bytes outside relocation fields must be equal, and every field must refer to the expected destination.
"""
import importlib.util
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3908_map_row_base", HERE.parent / "RE-004-i3908-fill-summaries/census.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

FREE = ("_rjem_sdallocx", ("got", 0x635DE30))
base.HERE, base.REL = HERE, HERE.relative_to(base.shared.ROOT).as_posix()
base.FUNCTIONS = [
    ("overlay_row", 0x2B92A50, 0x2B92BE6, "node115-i3908-overlay-row-2b92a50",
     "Row of a map laid over a base map, or error 9 (0x2b92a50)",
     [("ring6search", ("call", 0x24CB0A0)), ("search_tree", ("call", 0x35BF460)), ("ring6search", ("call", 0x4556410))]),
    ("second_or", 0x3703F00, 0x3704061, "node115-i3908-pair-second-or-3703f00",
     "Second part of a found pair, or the default (0x3703f00)",
     [("BTreeMap", ("call", 0x392F260)), FREE, FREE, ("dying_next", ("call", 0x3905A40)),
      ("drop_in_place", ("call", 0x36E01A0)), ("_Unwind_Resume", ("plt", 0x63F0A50)),
      ("panic_in_cleanup", ("got", 0x1680CAB))]),
]


def check_fields(target, rows, which):
    start, end, fields = base.FUNCTIONS[which][1], base.FUNCTIONS[which][2], base.FUNCTIONS[which][5]
    slots, body = target.relative(), target.body(start, end)
    if len(rows) != len(fields):
        raise ValueError(f"{len(rows)} relocation fields, expected {len(fields)}: {[r['symbol'] for r in rows]}")
    for row, (part, (kind, want)) in zip(rows, fields):
        at = row["offset"]
        dest = start + at + struct.unpack_from("<i", body, at)[0] - row["addend"]
        ok = part in row["symbol"] and (slots.get(dest) if kind == "got" else dest) == want
        ok &= (want in target.ends) == (kind != "plt")
        if not ok:
            raise ValueError(f"field +{at:#x} {row['symbol']} -> {dest:#x}, expected {part} {want:#x}")


def built(build):
    objects = [f for obj in sorted(Path(build).glob("*.rcgu.o")) for f in base.shared.parse_obj_funcs(obj)]
    out = []
    for part, *_ in base.FUNCTIONS:
        found = [f for f in objects if re.search(rf"\d{part}(17h[0-9a-f]{{16}}E)?", f["symbol"]) and "call_" not in f["symbol"]]
        if len(found) != 1:
            raise ValueError(f"expected one {part} in {build}, found {[f['symbol'] for f in found]}")
        for row in found[0]["relocations"]:
            # Crate hashes and the ThinLTO promotion suffix depend on the build directory; drop them.
            row["symbol"] = re.sub(r"17h[0-9a-f]{16}E|[.]llvm[.][0-9]+$", "", row["symbol"])
        out.append(found[0])
    return out


base.check_fields, base.built = check_fields, built
Target, check, verify = base.Target, base.check, base.verify

if __name__ == "__main__":
    base.main()
