#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x2f18430 with the node. MIT.

Same options as census.py of RE-004-i3908-fill-summaries, whose file handling is used here.
All bytes outside relocation fields must be equal, and every field must refer to the expected destination.
"""
import importlib.util
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3908_universe_row_base", HERE.parent / "RE-004-i3908-fill-summaries/census.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

FREE = ("_rjem_sdallocx", ("got", 0x635DE30))
base.HERE, base.REL = HERE, HERE.relative_to(base.shared.ROOT).as_posix()
base.FUNCTIONS = [
    ("universe_row", 0x2F18430, 0x2F186AA, "node115-i3908-perp-universe-row-2f18430",
     "Row of the perp universe reply from asset, token record and dex (0x2f18430)",
     [("5table", ("got", 0x3C43150)), ("3get", ("got", 0x449D7F0)), FREE, ("_Unwind_Resume", ("plt", 0x63F0A50))]),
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
