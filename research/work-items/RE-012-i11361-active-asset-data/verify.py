#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: /info `activeAssetData` of node #115, from the stored state to the reply.

Reads the pinned ELF as data; nothing of it is executed. Interprets the query 0x2b7ca30 with the reply
builder 0x2ed5b30 and all their callees, then the reply writer 0x2f13e00 behind 0x2f00c30, on
- registries with created DEXes (RE-012-i11361-deployed-dex-meta lays them out), for users without an account;
- Main with one account: its balance, two positions, the margin of its resting orders and custom tables.
Served: the allocator, memcpy, memset, memcmp and bcmp. 0x2f0196f..0x2f019be, two subtractions and two
divisions by 10^6 with SSE2 operations that tools/x86_115.py lacks, is computed here.
Writes vectors.json with --write; otherwise compares with it. Prints observations.txt.
"""
import importlib.util
import json
import pathlib
import random
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("meta", HERE.parent / "RE-012-i11361-deployed-dex-meta/verify.py")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
B, R, X, require = M.B, M.R, M.X, M.require

QUERY, BUILD, EXTRA, PAIR, PAIR_END = 0x2B7CA30, 0x2ED5B30, 0x2C65980, 0x2F0196F, 0x2F019BE
UNWRAP_NONE = 0x5C9F150
HASH_USER, HASH_ASSET, SEEDS = 0x4717440, 0x47172C0, (123, 987)
ROW, FOUND, NICHE, PRICE = B.ROW, M.FOUND, 1 << 63, 0x60
RANDOM_USER, RANDOM_USER_DONE = 0x64FDA20, 0x64FDA38
ZERO, SENTINEL = bytes(20), bytes.fromhex("4faec93ff98ab58bacb93dda550bcb8294e590ee")
USER = bytes([14]) * 20
_decode, _step = X.decode, X.Machine.step


def decode(read, va):
    if va == UNWRAP_NONE:
        raise X.Halt("panic")
    return X.Insn(va, PAIR_END - va, "excess pair", None, None, width=8) if va == PAIR else _decode(read, va)


def step(self, row):
    if row.op != "excess pair":
        return _step(self, row)
    out = b""
    for i, on in enumerate((self.regs[X.RSI] & 1, self.regs[X.RAX] & 1)):
        left = (self.xmm[1] >> 64 * i) - (self.xmm[0] >> 64 * i) & 2**64 - 1
        divisor = struct.unpack("<d", self.memory.bytes_at(0x450E80 + 8 * i, 8))[0]
        out += struct.pack("<d", (left - (left >> 63 << 64)) / divisor if on else 0.0)
    self.memory.put_bytes(self.regs[X.RDI], out)
    return row.next


X.decode, X.Machine.step = decode, step


class World(M.World):
    def __init__(self, image, rows, patches=None):
        super().__init__(image, rows, patches)
        self.writable()
        # What the first use would draw from the operating system (getrandom at 0x17719a4).
        self.mem.put_bytes(RANDOM_USER, b"\xa5" * 20)
        self.mem.write(RANDOM_USER_DONE, 4, 0)
        # 2025-02-01 (year << 13 | ordinal << 4 | flags), 01:00:00.5.
        self.mem.put_bytes(self.state + 0x60, struct.pack("<3I", 2025 << 13 | 32 << 4 | 2, 3600, 500_000_000))

    def words(self, at, *values):
        self.mem.put_bytes(at, struct.pack("<%dQ" % len(values), *(v & 2**64 - 1 for v in values)))

    def prices(self, pdi, prices):
        at = self.block(PRICE * len(prices))
        for i, price in enumerate(prices):
            self.words(at + PRICE * i + 0x20, price)
        self.words(self.rows + ROW * pdi + 0x148, len(prices), at, len(prices))

    def hashed(self, owner, function, key, value, size):
        """A map with one entry: the word of its hash and then the key are at `size` of the value."""
        entry, tags = self.block(len(value)), self.block(0xA0) + 0x80
        pointer = key
        if isinstance(key, bytes):
            pointer = self.place(len(key))
            self.mem.put_bytes(pointer, key)
        self.m.run(function, {X.RDI: SEEDS[0], X.RSI: SEEDS[1], X.RDX: pointer})
        digest = self.m.regs[X.RAX]
        value = value[:size] + struct.pack("<Q", digest) + (key if isinstance(key, bytes) else struct.pack("<Q", key)) + value[size + 8 + (20 if isinstance(key, bytes) else 8):]
        self.mem.put_bytes(entry, value)
        control = bytearray([255] * 16)
        control[digest & 15] = digest >> 57
        self.mem.put_bytes(tags, bytes(control) * 2)
        self.words(tags - 8 * ((digest & 15) + 1), 0)
        self.words(owner, 1, entry, 1, tags, 15, 13, 1, *SEEDS)
        return entry

    def account(self, case):
        at = self.rows
        assets = self.block(0x20 * len(case["markets"]))
        for i, (name, table, decimals, _) in enumerate(case["markets"]):
            self.b.string(assets + 0x20 * i, name.encode())
            self.mem.put_bytes(assets + 0x20 * i + 0x18, struct.pack("<IBB", table, 0, decimals))
        self.words(at, len(case["markets"]), assets, len(case["markets"]))
        self.mem.write(at + 0x509, 1, case["max_leverage"])
        tables = case["tables"]
        if tables:
            # A leaf of the map from the number to the description and the tiers.
            leaf = self.block(0x300)
            for i, (number, tiers) in enumerate(sorted(tables.items())):
                rows = self.block(0x28 * len(tiers))
                for k, (lower, leverage, deduction, cap) in enumerate(tiers):
                    self.words(rows + 0x28 * k, lower, int(cap is not None), cap or 0, deduction, leverage)
                self.words(leaf + 0x40 * i + 0x18, len(tiers), rows, 0, len(tiers))
                self.mem.write(leaf + 0x2C8 + 4 * i, 4, int(number))
            self.mem.write(leaf + 0x2F6, 2, len(tables))
            self.words(at + 0x30, NICHE, leaf, 0, len(tables))
        positions = sorted(case["positions"].items())
        if case["balance"] is not None:
            entry, held = self.block(0xA0), self.block(0x48 * max(1, len(positions)))
            for i, (asset, p) in enumerate(positions):
                self.words(held + 0x48 * i, int(asset), p["leverage"] << 32 | p["isolated"], p["raw"], p["size"], 0, 0, 0, 0, p["table"])
            self.words(entry, max(1, len(positions)), held, 0, len(positions))
            self.words(entry + 0x48, case["balance"])
            self.mem.put_bytes(entry + 0x80, case["user"])
            self.words(at + 0x60, 1, entry, 1)
        if case["orders"] is not None:
            aggregate, rows = case["orders"]
            index = self.hashed(at + 0xA8, HASH_USER, case["user"], bytes(0x70), 0x50)
            self.words(index + 0x48, aggregate)
            for asset, row in rows.items():
                self.hashed(index, HASH_ASSET, int(asset), struct.pack("<5QqI4x2Q", *row, 0, 0), 0x38)

    def query(self, coin, user):
        self.state_blocks = set(self.heap.live)
        out, text, at = self.place(0x80), self.place(0x18), self.place(20)
        name = self.place(len(coin))
        self.mem.put_bytes(name, coin.encode())
        self.words(text, len(coin), name, len(coin))
        self.mem.put_bytes(at, user)
        self.m.run(QUERY, {X.RDI: out, X.RSI: self.state, X.RDX: text, X.RCX: at})
        tag = self.mem.read(out, 2)
        if tag != FOUND:
            return tag
        require({BUILD, EXTRA} <= self.m.seen, "the builder is interpreted")
        return self.body(15, self.mem.bytes_at(out + 8, 0x68))


A = M.asset
CREATED = [None, M.dex([A("xyz:AA"), A("xyz:B", 49, 1, 0), A("xyz:C", 1, 2, 5), A("xyz:D", 0), A("xyz:E", 50), A("xyz:F", 21, 0, 6)],
                       halted=[10_004]),
           M.dex([A("abc:Q", 3, 1, 1)], star=True, name="abc")]
# (coin, user, price)
ASKED = [(coin, user, price) for coin in ("xyz:AA", "xyz:B", "xyz:C", "xyz:E", "xyz:F", "abc:Q") for user, price in
         ((USER, 1234), (USER, 1), (USER, 2**63 - 1), (ZERO, 70_000), (SENTINEL, 123_456_789_012))]
ASKED += [("xyz:AA", USER, 0), ("xyz:D", USER, 5), ("xyz:Z", USER, 5), ("q:AA", USER, 5), ("abc:AA", USER, 5)]


def created(image, coin, user, price, patches=None):
    world = World(image, CREATED, patches)
    for pdi, row in enumerate(CREATED):
        if row:
            world.prices(pdi, [price] * len(row["assets"]))
    return answer(world, coin, user)


def answer(world, coin, user):
    try:
        return world.query(coin, user)
    except X.Panicked:
        return "panic"
    except X.Halt as stop:
        # `panic_const_div_by_zero` or the fault of `div` itself.
        require("division by zero" in str(stop) or "panic" in str(stop), str(stop))
        return "panic"


def position(size, leverage, isolated=0, raw=0, table=None):
    return dict(size=size, leverage=leverage, isolated=isolated, raw=raw, table=table)


def main_case(coin="BTC", markets=(("BTC", 40, 5, 50_000), ("ETH", 25, 4, 3_000)), user=USER, balance=None, positions=(),
              orders=None, tables=(), max_leverage=10):
    markets = [list(m) for m in markets]
    positions = {str(k): dict(p, table=markets[k][1] if p["table"] is None else p["table"]) for k, p in dict(positions).items()}
    return dict(coin=coin, markets=markets, user=user, balance=balance, positions=positions, orders=orders,
                tables={str(k): v for k, v in dict(tables).items()}, max_leverage=max_leverage)


def main_reply(image, case, patches=None):
    world = World(image, [None], patches)
    world.prices(0, [price for *_, price in case["markets"]])
    world.account(case)
    return answer(world, case["coin"], case["user"])


def main_cases():
    usd = 1_000_000
    yield main_case()
    for user in (USER, ZERO, SENTINEL):
        yield main_case(user=user, balance=50 * usd)
        yield main_case(user=user, balance=50 * usd, positions={0: position(0, 3)})
    yield main_case(balance=-5)
    yield main_case(balance=50 * usd, positions={0: position(0, 7, 1)})
    for size in (150, -150):
        for isolated, raw in (0, 0), (1, 3 * usd - 50_000 * size), (1, -size * 50_000):
            for balance in (0, 9 * usd - (0 if isolated else 50_000 * size), 200 * usd):
                yield main_case(balance=balance, positions={0: position(size, 10, isolated, raw)})
    rng = random.Random(0x2B7CA30)
    pick = rng.choice
    for _ in range(260):
        prices = [pick((1, 50_000, 4_321, 10**9, rng.randint(1, 10**6))) for _ in range(2)]
        tables = {50: [(0, pick((3, 10, 25, 50)), 0, pick((None, None, 50 * usd, 10**12)))]}
        if rng.random() < 0.5:
            tables[50].append((pick((usd, 10**9)), pick((1, 2, 3)), pick((0, 16_000)), pick((None, 3 * usd))))
        markets = [("BTC", pick((40, 1, 10, 50)), pick((0, 2, 5, 6)), prices[0]), ("ETH", pick((25, 50, 3)), 4, prices[1])]
        held, sizes = {}, [0, 0]
        for asset in (0, 1):
            if rng.random() < 0.65:
                size = sizes[asset] = pick((-1, 1)) * pick((0, 1, 20, 150, 50_000))
                isolated = pick((0, 0, 1))
                equity = pick((0, usd, 13_333, 40 * usd, -5))
                held[asset] = position(size, pick((1, 3, 5, 10, 20)), isolated, (equity - size * prices[asset]) if isolated and size else 0)
        value = sum(-sizes[a] * prices[a] for a in held if not held[a]["isolated"])
        balance = value + pick((0, 1, -5, 10 * usd, 3 * usd, 10**12, rng.randint(0, 10**8)))
        orders = None
        if rng.random() < 0.6:
            asset = pick((0, 0, 1))
            lots = pick((0, 10, 200)), pick((0, 40, 60_000))
            leverage = held[asset]["leverage"] if asset in held else 10
            row = [prices[asset], *(n * prices[asset] for n in lots), *lots, sizes[asset], leverage]
            orders = [max(row[1:3]) // leverage + pick((0, usd)), {str(asset): row}]
        yield main_case(pick(("BTC", "BTC", "BTC", "ETH")), markets, balance=balance, positions=held, orders=orders,
                        tables=tables, max_leverage=pick((3, 10, 50)))


# One changed byte each: these branches of 0x2ed5b30 the other way round. With the case that notices it.
CONTROLS = [
    (0x2ED5C88, 0x82, 0), (0x2ED5F6D, 0x85, 0), (0x2ED613D, 0x82, 0), (0x2ED5DB6, 0x75, 14), (0x2ED5EE4, 0x72, 14),
    (0x2ED60F9, 0x75, 14), (0x2ED5E04, 0x85, 35), (0x2ED5F03, 0x75, 133),
]


def replies(image, patches=None):
    return ([[coin, user, price, created(image, coin, user, price, patches)] for coin, user, price in ASKED],
            [[case, main_reply(image, case, patches)] for case in main_cases()])


def main():
    image = X.load_image()
    found = replies(image)
    text = json.dumps(dict(rows=B.plain(CREATED), created=B.plain(found[0]), main=B.plain(found[1])), separators=(",", ":"), sort_keys=True).replace("],[{", "],\n[{") + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.json").write_text(text)
    require((HERE / "vectors.json").read_text() == text, "vectors.json")
    for coin, user, price, reply in found[0]:
        print("%s of 0x%s at %d: %s" % (coin, user.hex(), price, "error %#x" % reply if isinstance(reply, int) else reply))
    bodies = [reply for _, reply in found[1]]
    print("Main: %d replies, %d different, %d errors, %d panics" % (
        len(bodies), len(set(bodies)), sum(isinstance(b, int) for b in bodies), bodies.count("panic")))
    for at, value, number in CONTROLS:
        case, reply = found[1][number]
        require(image.blob[image.offset(at)] != value, "%#x is changed" % at)
        try:
            other = main_reply(image, case, {at: value})
        except (X.EvidenceError, X.Halt, X.Panicked, R.Fail, SystemExit) as stop:
            other = type(stop).__name__
        require(other != reply, "rejected: %#x" % at)
        print("control %#x=%#x, case %d: rejected" % (at, value, number))


if __name__ == "__main__":
    main()
