#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: /info `meta`, `allPerpMetas`, `marginTable`, `perpDexStatus` and
`clearinghouseState` of node #115 for created DEXes.

Reads the pinned ELF as data; nothing of it is executed. Lays registry rows out as
RE-012-i11361-deployed-dex-replies does. The target's own code makes the margin tables: 0x38dfb50 the
built-in ones and 0x3c41b70 the table 50 of a new DEX. Interprets the reader 0x297b760 of `meta`, the reader
0x237b7f0 of `allPerpMetas`, both with the projection 0x2f18a60, the reader 0x297c430 of `marginTable`,
and the reply writers behind 0x2f00c30. For `perpDexStatus` only the writer is interpreted; the division
at 0x2a50be0 is done here. The reader 0x297bb50 of `clearinghouseState` is interpreted for users
without an account, on a copy of the writable sections, with the block time at state +0x60.
Served: the allocator, memcpy, memset, memcmp and bcmp. Writes vectors.json with --write; otherwise
compares with it. Prints observations.txt.
"""
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("dexes", HERE.parent / "RE-012-i11361-deployed-dex-replies/verify.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
R, X, D, require = B.R, B.X, B.D, B.require

META, ALL, TABLE, PROJECT, MARKET, SETTING = (
    0x297B760, 0x237B7F0, 0x297C430, 0x2F18A60, 0x2F18430, 0x449D7F0)
NEW_TABLE, INIT_TABLES, TABLES, TABLES_DONE = 0x3C41B70, 0x38DFB50, 0x64FB8F0, 0x64FD8F0
FOUND, NICHE = 0x1A2, 1 << 63


# Every registry starts with Main, which has one asset here.
MAIN = [("BTC", 40, 0, 5)]


STATE, DATA_END = 0x297BB50, 0x6510000


def dex(assets, collateral=0, halted=(), star=False, name="xyz"):
    return dict(name=name, assets=assets, collateral=collateral, halted=halted, star=star)


def asset(name, table=10, mode=0, decimals=2):
    return name, table, mode, decimals


# What hl-node can create has one custom table, 50, and no fee settings of single assets.
THREE = [asset("xyz:AA"), asset("xyz:B", 49, 1, 0), asset("xyz:C", 1, 2, 8)]
CASES = {
    "one asset": [None, dex([asset("xyz:AA")])],
    "the three margin modes": [None, dex(THREE)],
    "a halted asset": [None, dex(THREE, halted=[10_001])],
    "all assets halted, and one of another DEX": [None, dex(THREE, halted=[1, 10_000, 10_001, 10_002, 20_000])],
    "a Star DEX": [None, dex(THREE, halted=[10_002], star=True)],
    "table 50": [None, dex([asset("xyz:AA", 50), asset("xyz:B", 0)])],
    "another collateral": [None, dex([asset("xyz:AA")], collateral=235)],
    "a name with a quote": [None, dex([asset('xyz:"\\')])],
    "the third DEX": [None, dex([asset("xyz:AA")], halted=[10_000]), dex([asset("abc:Q"), asset("abc:P", 3)], 1, [20_001], True, name="abc")],
}


class Text:
    """Every call into .text is interpreted, except the served ones."""

    def __init__(self, image, served):
        text = image.named[".text"]
        self.first, self.end, self.served = text["address"], text["address"] + text["size"], served

    def __contains__(self, at):
        return self.first <= at < self.end and at not in self.served


class World(B.World):
    def __init__(self, image, rows, patches=None):
        super().__init__(image, [None if row is None else dict(
            name=row["name"], full="", updater=None, assets=[a[0] for a in row["assets"]], caps=[], subs=[],
            limits=(0, 0, 0), shape="ring", fee=None, deployer=B.OWNER) for row in rows], patches)
        hooks = set(self.m.calls) - {PROJECT, 0x2B91F90, 0x4716880}
        self.m.real = Text(image, hooks)
        mem = self.mem
        made = self.place(0x2000)
        self.m.run(INIT_TABLES, {X.RDI: made})
        mem.statics.update((TABLES + 8 * i, mem.read(made + 8 * i, 8)) for i in range(0x400))
        mem.statics[TABLES_DONE] = 0
        for i, row in enumerate(rows):
            at = self.rows + B.ROW * i
            for k, (name, *numbers) in enumerate(MAIN if row is None else row["assets"]):
                if row is None:
                    entry = self.block(0x20)
                    mem.put_bytes(at, struct.pack("<3Q", 1, entry, 1))
                    self.b.string(entry, name.encode())
                mem.put_bytes(mem.read(at + 8, 8) + 0x20 * k + 0x18, struct.pack("<IBB", *numbers))
            if row is None:
                mem.put_bytes(at + 0x30, struct.pack("<4Q", 0, 8, 0, 0))
                continue
            self.m.run(NEW_TABLE, {X.RDI: at + 0x30, X.RSI: row["collateral"]})
            mem.write(at + 0x50, 8, i)
            mem.write(at + 0x58, 8, row["collateral"])
            mem.put_bytes(at + 0x3C0, struct.pack("<3Q", 0, 8, 0))
            mem.write(at + 0x408, 8, 0 if row["star"] else NICHE + 1)
            node = 0
            if row["halted"]:
                node = self.block(0x68)
                mem.put_bytes(node + 8, struct.pack("<%dQ" % len(row["halted"]), *sorted(row["halted"])))
                mem.write(node + 0x62, 2, len(row["halted"]))
            mem.put_bytes(at + 0x4C8, struct.pack("<3Q", node, 0, len(row["halted"])))
        self.state_blocks = set(self.heap.live)

    def ask(self, reader, name, extra=b""):
        query, out = self.place(0x20), self.place(0x100)
        self.b.string(query, name.encode())
        self.mem.put_bytes(query + 0x18, extra)
        self.m.run(reader, {X.RDI: out, X.RSI: query, X.RDX: self.state})
        return out

    def body(self, tag, payload):
        status, text = self.reply(tag, payload)
        require(status == 200, "status")
        return text

    def meta(self, name):
        out = self.ask(META, name)
        tag = self.mem.read(out, 2)
        if tag != FOUND:
            return tag
        require({PROJECT, MARKET, SETTING} <= self.m.seen, "the projection is interpreted")
        return self.body(5, self.mem.bytes_at(out + 8, 0x40))

    def all(self):
        source, out = self.place(0x18), self.place(0x18)
        self.mem.put_bytes(source, struct.pack("<3Q", self.rows, self.rows + B.ROW * self.count, self.state))
        self.m.run(ALL, {X.RDI: out, X.RSI: source})
        return self.body(6, self.mem.bytes_at(out, 0x18))

    def writable(self):
        """Backs .data and .bss with a copy, so that lazy statics can be made. Keeps what is there."""
        mem, image = self.mem, self.m.image
        data = image.named[".data"]
        low, start = data["address"], image.offset(data["address"])
        copy = bytearray(image.blob[start:start + data["size"]]).ljust(DATA_END - low, b"\0")
        for slot, value in image.relative().items():
            if low <= slot < low + data["size"]:
                struct.pack_into("<Q", copy, slot - low, value)
        for at in [at for at in mem.statics if low <= at < DATA_END]:
            struct.pack_into("<I" if at == TABLES_DONE else "<Q", copy, at - low, mem.statics.pop(at))
        locate = mem.locate
        mem.locate = lambda at, count: (copy, at - low) if low <= at and at + count <= DATA_END else locate(at, count)

    def clearinghouse_state(self, name, user):
        self.writable()
        # 2025-02-01 (year << 13 | ordinal << 4 | flags), 01:00:00.5.
        self.mem.put_bytes(self.state + 0x60, struct.pack("<3I", 2025 << 13 | 32 << 4 | 2, 3600, 500_000_000))
        out = self.ask(STATE, name, bytes([user]) * 20)
        tag = self.mem.read(out + 0x10, 2)
        return tag if self.mem.read(out, 8) == 1 else self.body(10, self.mem.bytes_at(out + 8, 0x70))

    def table(self, name, number):
        out = self.ask(TABLE, name, struct.pack("<I", number))
        tag = self.mem.read(out + 0x10, 2)
        return self.body(36, self.mem.bytes_at(out + 0x18, 0x60)) if tag == FOUND else tag


# One changed byte each.
CONTROLS = [
    (0x2F1862C + 4, 0x03, "szDecimals and the margin mode are exchanged"),
    (0x449D813 + 9, 0x7F, "a new DEX has the fee settings of a Star DEX"),
    (0x3C41BB6 + 3, 0x93, "the table of a new DEX is the built-in one of 51"),
    (0x2F18559 + 3, 0xC0, "the halted assets from another place"),
    (0x2B9208C + 3, 0x64, "the block time from another place"),
    (0x297C44D + 2, 0x14, "the table number from another place"),
]
ROWS = CASES["the third DEX"]
IDS = 0, 1, 49, 50, 51, 2**32 - 1


def replies(image, patches=None):
    found = []
    for name, rows in CASES.items():
        metas = {row["name"]: World(image, rows, patches).meta(row["name"]) for row in rows[1:]}
        found.append(dict(case=name, rows=rows, meta=metas, all=World(image, rows, patches).all()))
    return found, [[number, World(image, ROWS, patches).table("abc", number)] for number in IDS], [
        [name, user, World(image, ROWS, patches).clearinghouse_state(name, user)]
        for name, user in (("xyz", 0), ("abc", 14), ("q", 14))]


def main():
    image = X.load_image()
    found, tables, states = replies(image)
    status = [[units, World(image, ROWS).body(40, struct.pack("<d", units / 1e6))] for units in (0, -122, 5_000_000)]
    text = json.dumps(dict(metas=found, tables=tables, states=states, status=status), indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text)
    require((HERE / "vectors.json").read_text() == text, "vectors.json")
    for case in found:
        print(case["case"])
        for name, body in case["meta"].items():
            print("  meta %s %s" % (name, body))
        main_dex, *others = json.loads(case["all"])
        require(others == [json.loads(body) for body in case["meta"].values()], "allPerpMetas has the replies of meta")
    print("allPerpMetas, the entry of Main:", json.dumps(main_dex, separators=(",", ":"), sort_keys=True))
    for number, body in tables:
        print("marginTable %d: %s" % (number, "error %#x" % body if isinstance(body, int) else body))
    for name, user, body in states:
        print("clearinghouseState of 0x%s on %s: %s" % (bytes([user] * 20).hex(), name, "error %#x" % body if isinstance(body, int) else body))
    for units, body in status:
        print("perpDexStatus of %d units: %s" % (units, body))
    print("an unknown name: meta error %#x, marginTable error %#x" % (
        World(image, ROWS).meta("q"), World(image, ROWS).table("q", 1)))
    for at, value, name in CONTROLS:
        require(image.blob[image.offset(at)] != value, name)
        try:
            same = replies(image, {at: value}) == (found, tables, states)
        except (X.EvidenceError, X.Halt, X.Panicked, R.Fail, SystemExit):
            same = False
        require(not same, "rejected: " + name)
        print(f"control {at:#x}={value:#x}, {name}: rejected")


if __name__ == "__main__":
    main()
