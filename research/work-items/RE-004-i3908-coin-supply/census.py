#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x3c47b60 with the node. MIT.

Same options as census.py of RE-004-i3908-fill-summaries, whose file handling is used here.
All bytes outside relocation fields must be equal, and every field must refer to the expected destination.
"""
import importlib.util
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3908_coin_supply_base", HERE.parent / "RE-004-i3908-fill-summaries/census.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

ONCE_RS = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
MAP_RS = b"/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs"
RING = ("16binary_search_by", ("fn", 0x45547E0))
EMPTY = ("EMPTY_USER", ("lazy", 0x64FD958, 0x3D25C00))
FREE = ("_rjem_sdallocx", ("got", 0x635DE30))
base.HERE, base.REL = HERE, HERE.relative_to(base.shared.ROOT).as_posix()
base.FUNCTIONS = [
    ("8SpotMeta6supply", 0x3C47B60, 0x3C484EE, "node115-i3908-coin-supply-3c47b60",
     "Maximum, total and circulating supply of a spot token, with its holders that do not circulate (0x3c47b60)",
     [RING, RING, ("anon.", ("bytes", bytes(18) + b"\xde\xad")), ("4hash", ("fn", 0x47172C0)),
      ("12get_index_of", ("fn", 0x3ED2180)), ("btree..map..Iter", ("fn", 0x37C5980)), ("3get", ("fn", 0x4716CC0)),
      EMPTY, EMPTY, ("16binary_search_by", ("fn", 0x45584B0)), ("7Staking7summary", ("got", 0x3C3AE00)),
      ("8grow_one", ("got", 0x43BBE20)), EMPTY, EMPTY, ("anon.", ("bytes", struct.pack("<3Q", 0, 8, 8))),
      ("anon.", ("loc", ONCE_RS, 219, 20)), ("4Once4call", ("got", 0x5C87D50)),
      ("anon.", ("loc", b"l1/src/qtys/impl_wei.rs", 6, 1)), ("14quantity_alert", ("got", 0x4524E40)), FREE,
      ("anon.", ("loc", b"l1/src/spot_meta.rs", 119, 33)), ("13unwrap_failed", ("got", 0x1680C10)),
      ("anon.", ("loc", MAP_RS, 762, 26)), ("18panic_bounds_check", ("got", 0x1680CBF)), FREE,
      ("_Unwind_Resume", ("plt", 0x63F0A50))]),
]


def refers(target, dest, kind, *want):
    slots = target.relative()
    if kind == "got":
        return slots.get(dest) == want[0] and want[0] in target.ends
    if kind in ("fn", "plt"):
        return dest == want[0] and (dest in target.ends) == (kind == "fn")
    if kind == "bytes":
        return target.read(dest, len(want[0]))[1] == want[0]
    if kind == "lazy":  # the pointer to the initial value's function comes first
        return dest == want[0] and slots.get(dest) == want[1]
    size, line, column = struct.unpack("<QII", target.read(dest + 8, 16)[1])
    return dest in slots and (target.read(slots[dest], size)[1], line, column) == want


def check_fields(target, rows, which):
    start, end, fields = base.FUNCTIONS[which][1], base.FUNCTIONS[which][2], base.FUNCTIONS[which][5]
    body = target.body(start, end)
    if len(rows) != len(fields):
        raise ValueError(f"{len(rows)} relocation fields, expected {len(fields)}: {[r['symbol'] for r in rows]}")
    for row, (part, want) in zip(rows, fields):
        at = row["offset"]
        dest = start + at + struct.unpack_from("<i", body, at)[0] - row["addend"]
        if part not in row["symbol"] or not refers(target, dest, *want):
            raise ValueError(f"field +{at:#x} {row['symbol']} -> {dest:#x}, expected {part} {want}")


def built(build):
    objects = [f for obj in sorted(Path(build).rglob("coinsupply-*.o")) for f in base.shared.parse_obj_funcs(obj)]
    out = []
    for part, *_ in base.FUNCTIONS:
        found = [f for f in objects if part in f["symbol"]]
        if len(found) != 1:
            raise ValueError(f"expected one {part} in {build}, found {[f['symbol'] for f in found]}")
        for row in found[0]["relocations"]:
            # Crate hashes and the ThinLTO promotion suffix depend on the build directory; drop them.
            row["symbol"] = re.sub(r"17h[0-9a-f]{16}E|[.]llvm[.][0-9]+$|(?<=anon[.])[0-9a-f]{32}", "", row["symbol"])
        out.append(found[0])
    return out


base.check_fields, base.built = check_fields, built
Target, check, verify = base.Target, base.check, base.verify

if __name__ == "__main__":
    base.main()
