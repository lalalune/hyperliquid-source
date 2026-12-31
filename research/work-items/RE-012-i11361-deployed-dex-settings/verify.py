#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: /info `meta` and `marginTable` of node #115 for created DEXes whose deployer has set fees or
added margin tables.

Reads the pinned ELF as data; nothing of it is executed. The registry rows are those of
RE-012-i11361-deployed-dex-meta. The target's own writers change them: 0x448c930 (fee scale, growth mode and time
of an asset), 0x448d090 (growth mode alone), 0x469be20 (check of a new margin table) and 0x3c42880 (its insert).
Then the readers and the reply writers are interpreted as in that packet.
Writes vectors.json with --write; otherwise compares with it. Prints observations.txt.
"""
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("meta", HERE.parent / "RE-012-i11361-deployed-dex-meta/verify.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
B, X, require = M.B, M.X, M.require

SET_FEES, SET_MODE, CHECK, INSERT, OK = 0x448C930, 0x448D090, 0x469BE20, 0x3C42880, 0x1A2
EMPTY, ONCE = 0x450150, 0x64F01D8              # control bytes of an empty map; a finished std Once
ENABLED, DISABLED, BLOCKED = 0, 1, 2
FLAGS = {2024: 0o06, 2025: 0o11}                # day of the week of 1 January, and whether the year is common
# (year, day of the year, seconds, nanoseconds)
NOON, LATER, EXACT = (2025, 32, 43_200, 0), (2025, 365, 86_399, 999_999_999), (2024, 60, 3_600, 500_000_000)

# tables: description and tiers (lower bound in units, leverage); fees: asset, scale, mode, time or None for 0x448d090.
CASES = {
    "a scale": ([], [(0, 0.5, DISABLED, NOON)]),
    "growth mode": ([], [(1, 9.75, ENABLED, LATER)]),
    "two assets, set twice": ([], [(2, 3.0, DISABLED, NOON), (0, 0.0, ENABLED, NOON), (2, 1.25, DISABLED, EXACT)]),
    "back to the default": ([], [(0, 2.0, DISABLED, NOON), (0, 1.0, DISABLED, LATER)]),
    "a blocked asset": ([], [(0, 0.1, ENABLED, NOON), (0, 0.0, BLOCKED, None), (1, 1.0, BLOCKED, None)]),
    "a scale with many digits": ([], [(0, 1 / 3, DISABLED, EXACT), (1, 1e-7, DISABLED, EXACT)]),
    "one more table": ([("", [(0, 20)])], []),
    "tables with tiers": ([("tiered 10x", [(0, 10), (3_000_000_000, 5), (12_345_678, 3)][:2]),
                           ('a "b"\\', [(0, 50), (1, 49), (999_999_999_999_999, 1)])], []),
    "tables and fees": ([("t", [(0, 7), (500_000, 2)])], [(1, 2.5, DISABLED, NOON)]),
}
ASSETS = [M.asset("xyz:AA", 50), M.asset("xyz:B", 49, 1, 0), M.asset("xyz:C", 51, 2, 8)]


def assets(tables):
    """The last asset uses the first added table."""
    return ASSETS if tables else [*ASSETS[:2], M.asset("xyz:C", 1, 2, 8)]


class World(M.World):
    def __init__(self, image, tables, fees, patches=None):
        super().__init__(image, [None, M.dex(assets(tables), collateral=7)], patches)
        mem = self.mem
        row = self.rows + B.ROW
        mem.put_bytes(row + 0x3C0, struct.pack("<9Q", 0, 8, 0, EMPTY, 0, 0, 0, 1, 2))
        mem.statics[ONCE] = 0
        self.m.real.served.difference_update((SET_FEES, SET_MODE, CHECK, INSERT))
        for description, tiers in tables:
            raw, made, out = self.block(0x30), self.place(0x100), self.place(0x100)
            data = b"".join(struct.pack("<QQ", *tier) for tier in tiers)
            at = self.block(len(data))
            mem.put_bytes(at, data)
            self.b.string(raw, description.encode())
            mem.put_bytes(raw + 0x18, struct.pack("<3Q", len(tiers), at, len(tiers)))
            self.scratch.add(raw)
            self.m.run(CHECK, {X.RDI: made, X.RSI: raw, X.RDX: mem.read(row + 0x58, 8)})
            require(mem.read(made, 2) == OK, "the table passes")
            self.m.run(INSERT, {X.RDI: out, X.RSI: row, X.RDX: made + 8})
            require(mem.read(out, 2) == OK, "the insert")
        for index, scale, mode, when in fees:
            out, at = self.place(0x100), self.place(0x10)
            if when:
                year, day, seconds, nanos = when
                mem.put_bytes(at, struct.pack("<3I", year << 13 | day << 4 | FLAGS[year], seconds, nanos))
            self.m.xmm[0] = struct.unpack("<Q", struct.pack("<d", scale))[0]
            self.m.run(SET_FEES if when else SET_MODE,
                       {X.RDI: out, X.RSI: row, X.RDX: 10_000 + index, X.RCX: mode, X.R8: at})
            require(mem.read(out, 2) == OK, "the fees")
        self.state_blocks = set(self.heap.live)


def replies(image, patches=None):
    found = []
    for name, (tables, fees) in CASES.items():
        numbers = [51, 52, 53] if tables else [51]
        found.append(dict(
            case=name, tables=tables, fees=fees, assets=assets(tables),
            meta=World(image, tables, fees, patches).meta("xyz"),
            margin_tables=[[n, World(image, tables, fees, patches).table("xyz", n)] for n in numbers]))
    return found


# One changed byte each.
CONTROLS = [
    (0x449D8D4, 0x00, "the growth mode from the scale"),
    (0x449D8E9, 0x14, "the date from the seconds"),
    (0x449D8FE, 0xB6, "another scale for an asset without settings"),
    (0x449D8CA, 0x05, "settings of 32 more bytes"),
]


def main():
    image = X.load_image()
    found = replies(image)
    text = json.dumps(found, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text)
    for case in found:
        print(case["case"])
        print("  meta " + case["meta"])
        for number, body in case["margin_tables"]:
            print("  marginTable %d: %s" % (number, "error %#x" % body if isinstance(body, int) else body))
    require((HERE / "vectors.json").read_text() == text, "vectors.json")
    for at, value, name in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        try:
            same = replies(image, {at: value}) == found
        except (X.EvidenceError, X.Halt, X.Panicked, B.R.Fail, SystemExit):
            same = False
        require(not same, "rejected: " + name)
        print(f"control {at:#x}={value:#x}, {name}: rejected")


if __name__ == "__main__":
    main()
