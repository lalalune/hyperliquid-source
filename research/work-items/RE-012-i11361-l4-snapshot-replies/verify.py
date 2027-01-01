#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the file that node #115 makes for an l4Snapshots fileSnapshot, and its failures.

Interprets 0x273bd20 whole on a modelled state: the coin lookup, the walk over the books, the order
rows, the sort by name, and the JSON or MessagePack writer all run from the bytes of the pinned
ELF, which is read as data and never executed. Served: the allocator, memcpy, memcmp, bcmp,
ensure_dirs 0x15020f0 and the staged file write 0x15024a0. Prints the observations and compares
vectors.json, or writes it with --write.
"""
import importlib.util
import itertools
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "token_annotation_115", HERE.parent / "RE-015-i3921-token-annotation-115/replay.py")
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
X, D, require = T.X, T.D, T.require

SAVE, ENSURE_DIRS, WRITE, ERROR_DROP = 0x273BD20, 0x15020F0, 0x15024A0, 0x2308120
MEMCMP_SLOT, FAKE_MEMCMP, FAKE_DROP = 0x64DFB50, 0xFEED7000, 0xFEED6000
H = X.HEAP_BASE
REQUEST, PATH, FAILURE = H + 0x700, H + 0x780, H + 0x900
TEXT, BOOK_ROWS, BOOKS, SLABS = H + 0x20000, H + 0x28000, H + 0x29000, H + 0x30000
BOOK, ORDER, LEVEL = 0x120, 0x110, 0x88
HEIGHT = 1
TIFS = ("Alo", "Ioc", "Gtc", "FrontendMarket", "LiquidationMarket")

MARKETS = [("BTC", 5), ("ETH", 4), ("0G", 0), ("SIX", 6)]
DEX = [("abc:BTC", 2)]                               # a second DEX, not in the vectors
A, B = "aa" * 20, "0123456789abcdef0123456789abcdef01234567"


def row(asset, side, px, sz, orig, oid, user, tif, time, reduce_only=False, cloid=None, priority=None):
    return dict(asset=asset, side=side, px=px, sz=sz, orig=orig, oid=oid, user=user, tif=tif, time=time,
                reduceOnly=reduce_only, cloid=cloid, priority=priority)


# In book order: best price first, then the queue of a price.
ORDERS = [
    row(0, "B", 1_000_000, 100, 250, 10, A, "Alo", 1_700_000_000_000),
    row(0, "B", 1_000_000, 7, 7, 1 << 40, B, "Gtc", 1, True, bytes(range(16)).hex()),
    row(0, "B", 999_999, 1, 1, 300, A, "FrontendMarket", 200),
    row(0, "A", 1_000_001, 123_456_789, 123_456_789, 70_000, B, "Ioc", 65_536, priority=8000),
    row(0, "A", 1_500_005, 5, 6, 127, B, "LiquidationMarket", 128, priority=0),
    row(1, "A", 250_001, 10_000, 10_000, 128, A, "Gtc", (1 << 53) - 1),
    row(2, "B", 1, 3, 4, 0, B, "Gtc", 0, cloid="ff" * 16, priority=(1 << 32) - 1),
    row(3, "B", 12_345, 1_234_567, 1_234_567, 5, A, "Gtc", 255, True),
]


def order_bytes(order, following):
    """One slab entry: the fields that 0x22ef4c0 and 0x23db9b0 read."""
    b = bytearray(ORDER)
    struct.pack_into("<2Q", b, 0x10, following is not None, following or 0)
    struct.pack_into("<2Q", b, 0x58, 8, 0)           # no child orders
    struct.pack_into("<2Q", b, 0xB0, order["px"], order["time"])
    b[0xC0] = order["reduceOnly"]
    if order["cloid"]:
        b[0xC1:0xD2] = b"\x01" + bytes.fromhex(order["cloid"])
    b[0xD2] = order["side"] == "A"
    if order["priority"] is not None:
        struct.pack_into("<2I", b, 0xD8, 1, order["priority"])
    struct.pack_into("<3Q", b, 0xE0, order["sz"], order["orig"], order["oid"])
    b[0xF8:0x10C] = bytes.fromhex(order["user"])
    b[0x10D] = TIFS.index(order["tif"]) if order["tif"] else 5
    return bytes(b)


class State:
    """One or two DEX rows with their universes and books, as 0x22b6cd0 reads them."""

    def __init__(self, run, orders, second):
        self.run, self.mem = run, run.m.memory
        self.text, self.slab = TEXT, SLABS
        universes = [MARKETS, DEX] if second else [MARKETS]
        run.registry([None, b"abc"][: len(universes)])
        self.mem.put_bytes(BOOK_ROWS, bytes(0x400))
        self.mem.write(D.STATE + 0x28, 8, HEIGHT)
        self.mem.write(D.STATE + 0x4638, 8, BOOK_ROWS)
        self.mem.write(D.STATE + 0x4640, 8, len(universes))
        for index, markets in enumerate(universes):
            self.dex(index, markets, orders if index == 0 else [])

    def dex(self, index, markets, orders):
        mem, base = self.mem, D.ROWS + D.ROW * index
        universe = self.take(b"".join(
            struct.pack("<3Q", len(name), self.take(name.encode()), len(name)) + bytes((0, 0, 0, 0, 0, decimals, 0, 0))
            for name, decimals in markets))
        for offset, value in ((8, universe), (0x10, len(markets)), (0x50, index)):
            mem.write(base + offset, 8, value)
        books = BOOKS + 0x1000 * index
        mem.put_bytes(books, bytes(BOOK * len(markets)))
        mem.write(BOOK_ROWS + 0x200 * index + 8, 8, books)
        mem.write(BOOK_ROWS + 0x200 * index + 0x10, 8, len(markets))
        for position in range(len(markets)):
            at = books + BOOK * position
            mem.write(at + 0x110, 8, 10_000 * index + position)
            self.book(at, [order for order in orders if order["asset"] == position])

    def take(self, data):
        at, self.text = self.text, self.text + max(len(data) + 15 & ~15, 16)
        self.mem.put_bytes(at, data)
        return at

    def book(self, at, orders):
        slab = b""
        for half, side in enumerate("BA"):
            levels, count = b"", 0
            for _, queue in itertools.groupby((o for o in orders if o["side"] == side), lambda o: o["px"]):
                queue, first = list(queue), len(slab) // ORDER
                for n, order in enumerate(queue):
                    slab += order_bytes(order, first + n + 1 if n + 1 < len(queue) else None)
                levels += struct.pack("<3Q", 0, 1, first) + bytes(LEVEL - 24)
                count += 1
            if count:
                self.mem.put_bytes(at + 0xA8 + 0x20 * half, struct.pack("<4Q", count, self.large(levels), 0, count))
        if slab:
            self.mem.write(at + 0x88, 8, self.large(slab))
            self.mem.write(at + 0x90, 8, len(slab) // ORDER)

    def large(self, data):
        at, self.slab = self.slab, self.slab + len(data)
        self.mem.put_bytes(at, data)
        return at


def save(img, coin, path="out.json", users=False, triggers=False, details=False, height=False,
         orders=ORDERS, second=True, fail=None, patches=None, seen=None):
    """The calls that leave the function: ('dirs', path), ('write', bytes, path), ('drop', what)."""
    run = T.Run(img, patches)
    m, mem, events = run.m, run.m.memory, []
    m.step_limit = 4_000_000
    State(run, orders, second)
    mem.write(FAILURE, 8, FAILURE + 8)               # an error report: a pointer to its table
    mem.write(FAILURE + 8, 8, FAKE_DROP)

    def text(at, size):
        return mem.bytes_at(m.regs[at], m.regs[size])

    def ensure_dirs(m):
        events.append(("dirs", text(X.RDI, X.RSI).decode()))
        m.regs[X.RAX] = FAILURE if fail == "dirs" else 0

    def write(m):
        events.append(("write", bytes(text(X.RDI, X.RSI)), text(X.RDX, X.RCX).decode()))
        m.regs[X.RAX] = FAILURE if fail == "write" else 0

    def memcmp(m):
        a, b = text(X.RDI, X.RDX), text(X.RSI, X.RDX)
        m.regs[X.RAX] = ((a > b) - (a < b)) & 0xFFFFFFFF

    def drop(m):
        require(m.regs[X.RDI] == FAILURE, "dropped report")
        events.append(("drop", "the failure"))

    for target, hook in ((ENSURE_DIRS, ensure_dirs), (WRITE, write)):
        m.calls[target] = m.slots[target] = hook
    m.real = m.real - {ENSURE_DIRS, WRITE}
    mem.statics[MEMCMP_SLOT] = FAKE_MEMCMP
    m.slots[FAKE_MEMCMP], m.slots[FAKE_DROP] = memcmp, drop
    step = m.step

    def watched(row):
        if row.va == ERROR_DROP:
            events.append(("drop", hex(mem.read(m.regs[X.RDI], 2))))
        return step(row)
    m.step = watched
    if coin is None:
        mem.put_bytes(REQUEST, struct.pack("<3Q", 1 << 63, 0, 0))
    else:
        run.string(REQUEST, coin.encode())
    mem.put_bytes(REQUEST + 0x18, bytes((users, triggers, details)))
    mem.put_bytes(PATH, path.encode())
    m.run(SAVE, {X.RDI: REQUEST, X.RSI: D.STATE, X.RDX: PATH, X.RCX: len(path), X.R8: int(height)})
    require(not run.heap.live, "every block is freed")
    if seen is not None:
        seen.update(m.seen)
    return events


def vectors(img, seen):
    cases = []
    for coin in (None, "BTC"):
        for users, triggers, details, height in itertools.product((False, True), repeat=4):
            for path in ("out.json", "out.rmp"):
                events = save(img, coin, path, users, triggers, details, height, second=False, seen=seen)
                require([e[0] for e in events] == ["dirs", "write"] and events[1][2] == path, "one file")
                data = events[1][1]
                body = {"json": data.decode()} if path.endswith("json") else {"rmp": data.hex()}
                cases.append(dict(coin=coin, users=users, triggers=triggers, details=details, height=height, **body))
    return dict(height=HEIGHT, markets=MARKETS, orders=ORDERS, cases=cases)


def failures(img, **kw):
    lines = []
    for coin in ("NOPE", "btc", "", "BTC ", "@1", "#1", "@x", "PURR/USDC", "abc:NOPE", "zzz:BTC", "X" * 100, "X" * 101):
        for path in ("out.json", "out.rmp", "/dev/null"):
            events = save(img, coin, path, details=path == "out.rmp", **kw)
            require(len(events) == 1 and events[0][0] == "drop", "one dropped error")
        label = f"{coin[:1]!r} x {len(coin)}" if len(coin) > 20 else repr(coin)
        lines.append(f"  coin {label}: no file, dropped error {events[0][1]}")
    for fail in ("dirs", "write"):
        for details in (False, True):
            for height in (False, True):
                events = [e[0] for e in save(img, "BTC", details=details, height=height, fail=fail, **kw)]
                require(events == (["dirs", "drop"] if fail == "dirs" else ["dirs", "write", "drop"]), "failure events")
        lines.append(f"  {'ensure_dirs' if fail == 'dirs' else 'file write'} fails: {' -> '.join(events)}, returns")
    require(save(img, "BTC", "/dev/null", **kw) == [], "discard")
    lines.append("  path /dev/null with a listed coin: no call")
    return lines


def main():
    img = X.load_image()
    seen = set()
    got = vectors(img, seen)
    text = json.dumps(got, indent=1, ensure_ascii=False, sort_keys=True) + "\n"
    target = HERE / "vectors.json"
    if "--write" in sys.argv[1:]:
        target.write_text(text)
    require(target.read_text() == text, "vectors.json")
    print(f"node #115 {X.SHA256}")
    print(f"{len(got['cases'])} files of {len(ORDERS)} orders in {len(MARKETS)} markets equal vectors.json")
    print("failures of 0x273bd20:")
    print("\n".join(failures(img)))
    none = [dict(ORDERS[0], tif=None)]
    data = save(img, "BTC", orders=none, seen=seen)[1][1]
    require(json.loads(data)[0][1][0][0]["tif"] is None, "absent tif")
    print("time in force 5: null")
    names = [name for name, _ in json.loads(save(img, None, orders=[], seen=seen)[1][1])]
    print("every market, second DEX included, by name:", " ".join(names))
    starts = sorted({img.fde(va)[0] for va in seen})
    print(f"interpreted: {len(seen)} instructions of {len(starts)} functions")
    print(" ".join(f"{va:#x}" for va in starts))
    # One-byte changes to the target, in the interpreter only.
    btc = save(img, "BTC", orders=ORDERS)
    for va, byte, label, run in (
            (0x273BD73, 0x85, "0x273bd72 je -> jne: details inverted", lambda p: save(img, "BTC", patches=p) == btc),
            (0x22B7217, 0xEB, "0x22b7217 je -> jmp: a failed write keeps its error",
             lambda p: save(img, "BTC", fail="write", patches=p) == save(img, "BTC", fail="write")),
            (0x22B714B, 0x66, "0x22b7148 bound 101 -> 102: 101 bytes reach the lookup",
             lambda p: save(img, "X" * 101, patches=p) == save(img, "X" * 101))):
        old = img.blob[img.offset(va)]
        require(old != byte, "a change")
        try:
            same = run({va: byte})
        except (SystemExit, X.Halt, X.Panicked, X.EvidenceError, T.P.PanicCalled):
            same = False
        require(not same, label)
        print(f"rejected: {label}")


if __name__ == "__main__":
    main()
