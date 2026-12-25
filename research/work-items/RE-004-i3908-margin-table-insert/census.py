#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x3c42880 with the node. MIT.

Same options as census.py of RE-004-i3908-fill-summaries, whose file handling is used here.
All bytes outside relocation fields must be equal, and every field must refer to the expected destination.
"""
import importlib.util
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3908_margin_table_base", HERE.parent / "RE-004-i3908-fill-summaries/census.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

ONCE_RS = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
FREE = ("_rjem_sdallocx", ("got", 0x635DE30))
NEXT = ("dying_next", ("fn", 0x39077C0))
MESSAGE = ("anon.", ("bytes", b"Out of bounds access"))
ROW = ("anon.", ("loc", b"base/src/l1_map/entry.rs", 64, 17))
EXPECT = ("expect_failed", ("got", 0x1680BD0))
SETTING = ("7setting7SETTING", ("once", 0x64F01C0, 0x1568DE0))
IN_CLEANUP = ("panic_in_cleanup", ("got", 0x1680CAB))
base.HERE, base.REL = HERE, HERE.relative_to(base.shared.ROOT).as_posix()
base.FUNCTIONS = [
    ("insert_table", 0x3C42880, 0x3C43141, "node115-i3908-margin-table-insert-3c42880",
     "Store a custom margin table under the next id of the perp metadata (0x3c42880)",
     [FREE, FREE, NEXT, ("SpecFromIter", ("fn", 0x3DC5230)), ("btree..map..IntoIter", ("fn", 0x393DD50)),
      ("16binary_search_by", ("fn", 0x4556C50)), ("9from_iter", ("fn", 0x387E910)),
      ("btree..map..BTreeMap", ("fn", 0x39344E0)), ("10insert_mut", ("fn", 0x4549C40)),
      ("vec_deque..VecDeque", ("fn", 0x458EA60)), FREE, FREE, FREE, ("12insert_entry", ("fn", 0x3709EA0)),
      MESSAGE, ROW, EXPECT, NEXT, SETTING, SETTING, SETTING,
      ("anon.", ("bytes", struct.pack("<3Q", 0, 8, 8))), ("anon.", ("loc", ONCE_RS, 219, 20)),
      ("4Once4call", ("got", 0x5C87D50)), MESSAGE, ROW, EXPECT, FREE,
      ("drop_in_place$LT$l1..table..Table", ("fn", 0x3D0FD00)), IN_CLEANUP,
      ("drop_in_place$LT$l1..table..Table", ("fn", 0x3F400D0)), ("_Unwind_Resume", ("plt", 0x63F0A50)), IN_CLEANUP]),
]


def refers(target, dest, kind, *want):
    slots = target.relative()
    if kind == "got":
        return slots.get(dest) == want[0] and want[0] in target.ends
    if kind in ("fn", "plt"):
        return dest == want[0] and (dest in target.ends) == (kind == "fn")
    if kind == "bytes":
        return target.read(dest, len(want[0]))[1] == want[0]
    if kind == "once":  # the pointer to the initial value's function, and the state "not started" behind 24 bytes
        return dest == want[0] and slots.get(dest) == want[1] and target.read(dest + 24, 4)[1] == struct.pack("<I", 3)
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
    objects = [f for obj in sorted(Path(build).glob("*.rcgu.o")) for f in base.shared.parse_obj_funcs(obj)]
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
