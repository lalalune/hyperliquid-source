#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x57cbe30 and its copy 0x269b140 with the node. MIT.

Same options as census.py of RE-004-i3908-fill-summaries, whose file handling is used here.
All bytes outside relocation fields must be equal, and every field must refer to the expected
destination. The jump table of the rebuild is compared with the node's entry by entry.
"""
import importlib.util
import re
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3908_spot_mode_base", HERE.parent / "RE-004-i3908-fill-summaries/census.py")
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

ARMS = [0x1BB, 0x1B, 0xE6, 0x1B6]  # offsets of the four arms, as in the rebuild's jump table
EMPTY = ("EMPTY_USER", ("static", 0x64FD958))
GET, RING = ("IndexMap", ("call", 0x4716CC0)), ("ring_search", ("call", 0x45584B0))
UNDERFLOW = [("anon", ("loc", b"l1/src/qtys/impl_wei.rs", 6, 1)), ("quantity_alert", ("got", 0x4524E40))]
ONCE = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
FORCE = [EMPTY, EMPTY, ("anon", ("vtable", 0x6476B20)), ("anon", ("loc", ONCE, 219, 20)), ("Once4call", ("got", 0x5C87D50))]
LOOKUP = [GET, EMPTY, EMPTY]
FIELDS = [("available_by_mode", ("arms",)), *LOOKUP, *LOOKUP, RING, RING, *UNDERFLOW, *UNDERFLOW, *FORCE, *FORCE]

base.HERE, base.REL = HERE, HERE.relative_to(base.shared.ROOT).as_posix()
base.FUNCTIONS = [
    ("available_by_mode", start, start + 842, f"node115-i3908-spot-available-by-mode-{start:x}",
     f"A user's spot balance less hold for modes 1 and 2, no amount for modes 0 and 3 ({start:#x})", FIELDS)
    for start in (0x57CBE30, 0x269B140)]


def check_fields(target, rows, which):
    start, end = base.FUNCTIONS[which][1:3]
    slots, body = target.relative(), target.body(start, end)
    if len(rows) != len(FIELDS):
        raise ValueError(f"{len(rows)} relocation fields, expected {len(FIELDS)}")
    for row, (part, want) in zip(rows, FIELDS):
        at, kind = row["offset"], want[0]
        dest = start + at + struct.unpack_from("<i", body, at)[0] - row["addend"]
        ok = part in row["symbol"]
        if kind == "arms":
            table = struct.unpack("<4i", target.read(dest, 16)[1])
            ok &= [dest + entry - start for entry in table] == ARMS
        elif kind == "call":
            ok &= dest == want[1] and dest in target.ends
        elif kind == "static":
            ok &= dest == want[1]
        elif kind == "got":
            ok &= slots.get(dest) == want[1] and want[1] in target.ends
        elif kind == "vtable":  # no drop glue, size 8, align 8, then functions
            ok &= dest == want[1] and target.read(dest, 24)[1] == struct.pack("<3Q", 0, 8, 8) and slots[dest + 24] in target.ends
        else:
            size, line, column = struct.unpack("<QII", target.read(dest + 8, 16)[1])
            ok &= dest in slots and (target.read(slots[dest], size)[1], line, column) == want[1:]
        if not ok:
            raise ValueError(f"field +{at:#x} {row['symbol']} -> {dest:#x}, expected {part} {want}")


def built(build):
    objects = [o for o in sorted(Path(build).rglob("spotmode-*.o"))]
    found = [(o, f) for o in objects for f in base.shared.parse_obj_funcs(o) if "available_by_mode" in f["symbol"]]
    if len(found) != 1:
        raise ValueError(f"expected one available_by_mode, found {len(found)}")
    obj, func = found[0]
    # Entry i is PC-relative to itself, so its arm is the addend less 4 * i.
    dump = subprocess.run(["readelf", "-rW", obj], capture_output=True, text=True, check=True).stdout
    table = re.search(r"'\.rela\.rodata\.[^']*available_by_mode[^']*'.*?\n\n", dump + "\n", re.S).group(0)
    addends = [int(x, 16) for x in re.findall(r"R_X86_64_PC32 .* \+ ([0-9a-f]+)$", table, re.M)]
    if [a - 4 * i for i, a in enumerate(addends)] != ARMS:
        raise ValueError(f"jump table differs: {addends}")
    for row in func["relocations"]:
        # Crate and constant hashes depend on the build directory; drop them.
        row["symbol"] = re.sub(r"17h[0-9a-f]{16}E|(?<=anon[.])[0-9a-f]{32}(?=[.])", "", row["symbol"])
    return [func, func]


base.check_fields, base.built = check_fields, built
Target, check, verify = base.Target, base.check, base.verify

if __name__ == "__main__":
    base.main()
