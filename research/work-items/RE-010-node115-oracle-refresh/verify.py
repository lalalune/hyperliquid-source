#!/usr/bin/env python3
"""RE-010: interpret how node #115 decides that its borrow-lend step is due, accrues interest and sets oracle prices.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x369a480 from entry to return with everything below it
except the map of findings 0x3ce2d10, and the stretch 0x2be79b4..0x2be7ab5 of 0x2bdf8f0.

    python3 research/work-items/RE-010-node115-oracle-refresh/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-oracle-refresh/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import importlib.util
import json
import random
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "backstop_withdrawal_115", PACKET.parent / "RE-010-node115-backstop-withdrawal/verify.py")
base = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(base)
trading, text, upsert, words = base.trading, base.text, base.upsert, base.words
MAX, STATE, SCALE = base.MAX, base.STATE, base.SCALE

DATA = ROOT / "src/exchange/tests/data"
RESULT = PACKET / "verification.json"
REFRESH, PX, ITERATE, MEDIAN, FIND = 0x369A480, 0x369F730, 0x4506810, 0x452AEC0, 0x45547E0
KEEP = 0x3CE2D10  # hook
GROW_PRICES, GROW_TEXTS = 0x43BBCD0, 0x14522B0  # hooks: both double a vector
DUE, RUN, SKIP = 0x2BE79B4, 0x2BE7AB5, 0x2BE832F
SLOTS = {0x64E7950: REFRESH, 0x64E7828: 0x36A0200, 0x64E6468: text.SCALE, 0x64E8D40: GROW_PRICES, 0x64DFBE8: GROW_TEXTS}
BOLE, SPOT, NATIVE = STATE + 0x670, STATE + 0x80, STATE + 0x7A0
INTERVAL, LAST = STATE + 0x718, STATE + 0x720
FIELDS = struct.Struct("<20Q3I")


class Rig(base.Rig):
    refresh_under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.calls[KEEP] = self.keep
        self.slots.update({GROW_PRICES: lambda m: self.double(m, 8, 4), GROW_TEXTS: lambda m: self.double(m, 16, 4)})
        if Rig.refresh_under is None:
            Rig.refresh_under = text.closure(image, (REFRESH,), {*self.slots, *self.calls, text.UNWIND})
        self.real = (self.real | Rig.refresh_under) - {KEEP, GROW_PRICES, GROW_TEXTS}

    def double(self, m, size, least):
        memory, vector = m.memory, m.regs[x.RDI]
        capacity, old = memory.read(vector, 8), memory.read(vector + 8, 8)
        new = max(least, 2 * capacity)
        at = self.take(new * size)
        if capacity:
            memory.copy(at, old, capacity * size)
            del self.live[old]
        memory.put_bytes(vector, words(new, at))

    def keep(self, m):
        """The map of findings is local to the function and dropped at its end. It stays empty here."""
        memory = m.memory
        capacity, at, count = struct.unpack("<3Q", memory.bytes_at(m.regs[x.RCX], 24))
        if memory.bytes_at(m.regs[x.RSI], 32) != words(0, 8, 0, 0) or count > capacity:
            raise x.Halt("unexpected findings")
        rows = [struct.unpack("<2Q", memory.bytes_at(at + 16 * row, 16)) for row in range(count)]
        self.found.append("%d:%s" % (m.regs[x.RDX], ",".join(memory.bytes_at(*row).decode().replace(" ", "_") for row in rows)))
        del self.live[at]
        memory.write(m.regs[x.RDI], 8, upsert.NICHE)

    def refresh(self, case, layout):
        chain, now, fee, usdt, native_px, native, tokens, pairs, prices, perps, reserves = case
        self.begin()
        self.take(0x1000)
        memory, self.found, self.reports = self.memory, [], 0
        self.place_meta(tokens, pairs)
        self.place(base.PRICES, [words(*row) for row in sorted(prices.items())], 8, base.PRICE_NODE, layout)
        rows = [words(key) + FIELDS.pack(row[0] is not None, row[0] or 0, *row[1:]) + bytes(4) for key, row in sorted(reserves.items())]
        self.place(base.RESERVES, rows, 0xB0, upsert.RESERVE_NODE, layout)
        memory.write(base.FEE, 8, fee)
        memory.put_bytes(NATIVE, words(usdt, native_px))
        memory.put_bytes(SPOT, words(native is not None, native or 0))
        index, rows, count, known = perps
        dex, names, contexts = self.take(0x510), self.take(0x60 * rows + 1), self.take(0x60 * count + 1)
        memory.put_bytes(dex, bytes([0xC3]) * 0x510)
        memory.put_bytes(names, bytes([0xC5]) * 0x60 * rows)
        memory.put_bytes(contexts, bytes([0xC7]) * 0x60 * count)
        memory.put_bytes(dex, words(rows, names, rows))
        memory.write(dex + 0x50, 8, index)
        memory.put_bytes(dex + 0x148, words(count, contexts, count))
        for at in range(max(rows, count)):
            name, decimals, oracle, mark = known.get(at, ("X", 2, 0, 0))
            if at < rows:
                label = self.take(len(name) + 4)
                memory.put_bytes(label, name.encode() + b"....")
                memory.put_bytes(names + 0x20 * at, words(len(name) + 4, label, len(name)))
                memory.write(names + 0x20 * at + 0x1D, 1, decimals)
            if at < count:
                memory.write(contexts + 0x60 * at, 8, oracle)
                memory.write(contexts + 0x60 * at + 0x20, 8, mark)
        time = self.take(16)
        memory.put_bytes(time, struct.pack("<3I", *now))
        kept, before = set(self.live), memory.bytes_at(STATE, base.votes.STATE_SIZE)
        try:
            self.run(REFRESH, {x.RDI: BOLE, x.RSI: chain, x.RDX: time, x.RCX: base.PRICES, x.R8: SPOT, x.R9: dex})
        except x.Panicked as stop:
            return "panic:%s" % stop, "-"
        self.finish(kept)
        if memory.bytes_at(STATE, base.votes.STATE_SIZE) != before:
            raise x.Halt("the state changed outside the reserves")
        after = {int.from_bytes(key, "little"): FIELDS.unpack(memory.bytes_at(at, FIELDS.size))
                 for at, key in self.walk(base.RESERVES, upsert.RESERVE_NODE)[0]}
        if list(after) != sorted(reserves):
            raise x.Halt("the keys changed")
        after = {key: (row[1] if row[0] else None, *row[2:]) for key, row in after.items()}
        return shown_reserves({key: row for key, row in after.items() if row != reserves[key]}), " ".join(sorted(
            self.found, key=lambda row: int(row.split(":")[0]))) or "-"

    def due(self, case):
        now, interval, last = case
        self.begin()
        memory = self.memory
        memory.put_bytes(INTERVAL, words(interval, last))
        before = memory.bytes_at(STATE, base.votes.STATE_SIZE)
        self.regs = [x.POISON] * 16
        self.regs[x.RSP] = frame = x.STACK_TOP - 0x1000 & ~15
        memory.write(frame + 0x18, 8, STATE)
        memory.put_bytes(frame + 0x1C0, struct.pack("<3I", *now))
        pc = DUE
        try:
            while pc not in (RUN, SKIP):
                row = self.cache.get(pc)
                if row is None:
                    row = self.cache[pc] = x.decode(self.read_code, pc)
                self.seen.add(pc)
                pc = self.step(row)
        except x.Halt as stop:
            if not str(stop).startswith("division by zero"):
                raise
            return "panic"
        after = memory.bytes_at(STATE, base.votes.STATE_SIZE)
        at = LAST - STATE
        if after[:at] != before[:at] or after[at + 8:] != before[at + 8:]:
            raise x.Halt("the state changed outside the clock")
        return "%d:%d" % (pc == RUN, memory.read(LAST, 8))


LOCAL, SANDBOX, TESTNET, MAINNET = range(4)
THEN, NOW = base.THEN, base.NOW
E8 = 10 ** 8


def reserve(px=1, low=0, high=0, ltv=None, clock=NOW):
    """Nothing accrues unless `clock` is in the past."""
    return (ltv, px, 700 * E8, 5, 0, low, high, 300 * E8, 1, 2, SCALE, 1000 * E8, 3, 4, SCALE, 0, SCALE, SCALE // 20, 8 * SCALE // 10, *clock)


# Token, its perp, the name of the perp, and its decimals.
LISTED = {LOCAL: ((3, 0, "BTC", 5),), SANDBOX: (), TESTNET: ((1, 125, "PURR", 0), (1105, 135, "HYPE", 2)),
          MAINNET: ((150, 159, "HYPE", 2), (197, 0, "BTC", 5))}
SPOT_ONLY = {LOCAL: (), SANDBOX: (), TESTNET: (1204, 1435, 1503, 1543, 1544), MAINNET: (268, 360)}
KNOWN = sorted({0} | {row[0] for rows in LISTED.values() for row in rows} | {token for rows in SPOT_ONLY.values() for token in rows})


def market(tokens, size=2, wei=8, other=()):
    """The table of tokens up to the last one in use. Each token in use has a pair with token 1, then one with token 0."""
    table, pairs = [(8, 8, ())] * (max(tokens, default=0) + 1), []
    for token in tokens:
        if token:
            table[token] = (size, wei, (len(pairs), len(pairs) + 1))
            pairs += [(token, 7), (token, 0)]
    for token, row in dict(other).items():
        table[token] = row
    return tuple(table), tuple(pairs)


def cases():
    def case(chain, tokens, perps=None, prices=None, native=None, usdt=1.0, native_px=1.0, now=NOW, fee=SCALE // 10, count=160,
             contexts=160, index=0, size=2, other=(), pairs=None, reserves=None):
        table, listed = market(tokens, size, other=other)
        return (chain, now, fee, x.to_bits(usdt), x.to_bits(native_px), native, table, listed if pairs is None else pairs, prices or {},
                (index, count, contexts, perps or {}), {token: reserve() for token in tokens} if reserves is None else reserves)

    def raw(value, decimals):
        return round(value * 10 ** decimals)

    def one(chain, token, perp, name, spot, mark, oracle, decimals=2, size=2, **more):
        """Prices in USDC, stored with the decimals of the token and of the perp."""
        perps = {perp: (name, decimals, raw(oracle, 6 - decimals), raw(mark, 6 - decimals))}
        return case(chain, [0, token], perps, {} if spot is None else {token: raw(spot, 8 - size)}, size=size, **more)

    # Which perp each chain uses for which token.
    for chain in range(4):
        perps = {at: ("P%d" % at, 2, 10000 * (100 + at), 10000 * (100 + at)) for at in (0, 1, 3, 125, 135, 150, 159)}
        yield case(chain, KNOWN, perps, {token: 10 ** 8 for token in KNOWN})
        yield case(chain, KNOWN, perps)
        near = sorted({token + more for token in KNOWN for more in (-1, 1) if token + more > 0} - set(KNOWN))
        yield case(chain, near, perps, {token: 10 ** 8 for token in near})
        yield case(chain, [])
    for chain, rows in LISTED.items():
        for token, perp, name, decimals in rows:
            # Every subset of the three prices, and the native price in place of the oracle price.
            for native in (None, token, token + 1):
                for missing in range(8):
                    for other in (1.0, 0.0):
                        spot, mark, oracle = (None if missing & 1 else 25.0, 0 if missing & 2 else 25.1, 0 if missing & 4 else 25.2)
                        yield one(chain, token, perp, name, spot, mark, oracle, native=native, native_px=25.15 * other, usdt=0.999)
            # The median of three and of two prices in every order, and the range of 1.01.
            for spot, mark, oracle in ((1, 2, 3), (1, 3, 2), (2, 1, 3), (2, 3, 1), (3, 1, 2), (3, 2, 1), (1, 1, 2), (2, 1, 2), (100, 101, 100),
                                       (100, 101.01, 100), (100, 100, 101), (101, 100, 100), (101.01, 100, 100), (99, 100, 100), (99.01, 100, 100)):
                yield one(chain, token, perp, name, spot, mark, oracle)
                yield one(chain, token, perp, name, None, mark, oracle)
                yield one(chain, token, perp, name, spot, 0, oracle)
            yield case(chain, [token], {perp: (name, 2, 0, 0)}, {token: 0})  # a spot price of zero
            yield case(chain, [token], {perp: (name, 2, 10 ** 6, 0)}, {token: 0})
            yield case(chain, [token], {perp: (name, 2, 10 ** 6, 10 ** 6)}, {token: 0})
            yield case(chain, [token], {perp: (name, 2, 0, 0)}, {token: MAX})
            yield case(chain, [token], {perp: (name, 2, 0, 10 ** 16)}, {token: MAX})
            # Only HYPE and PURR are not converted from USDT.
            for label in ("HYPE", "PURR", "BTC", "HYPE2", "HYP", "hype", "PURS", "", "kPURR"):
                yield one(chain, token, perp, label, 20, 20, 20, usdt=0.98765)
            for usdt in (0.0, -0.0, -1.0, 1e-300, 1e300, float("inf"), float("nan"), 0.999875, 1.00025, 5e-324):
                for native in (None, token):
                    yield one(chain, token, perp, "BTC", 20, 20, 20, usdt=usdt, native=native, native_px=20.0)
            for px in (0.0, -0.0, -1.0, 1e-300, 5e-324, 1e300, float("inf"), float("-inf"), float("nan"), 1e13, 9.2e12, 79228162514264337593543950335.0,
                       79228162514264337593543950336.0, 1e-28):
                yield one(chain, token, perp, name, 20, 20, 20, native=token, native_px=px)
            # The perp is not there: too few, or not the first DEX.
            for count in (0, perp, perp + 1):
                yield one(chain, token, perp, name, 20, 20, 20, count=count, contexts=160)
            for index in (1, 7):
                yield one(chain, token, perp, name, 20, 20, 20, index=index)
            yield one(chain, token, perp, name, 20, 20, 20, contexts=perp)
            # Decimals of the perp and of the token; half to even.
            for decimals in (0, 1, 3, 4, 5, 6, 7, 255):
                for label in ("HYPE", "BTC"):
                    yield case(chain, [token], {perp: (label, decimals, 1234567, 1234568)}, {token: 10 ** 8}, usdt=0.5)
            for size in (0, 1, 5, 7, 8, 9):
                yield case(chain, [token], {perp: (name, 2, 15, 25)}, {token: 3}, size=size)
                yield case(chain, [token], {perp: (name, 0, 1500000, 2500000)}, {token: 3}, size=size)
                yield case(chain, [token], {perp: (name, 0, 500000, 500001)}, {}, size=size)
            for mark in (1, 2 ** 32 - 1, 2 ** 32 + 1, 2 ** 53 - 1, 2 ** 53 + 1, 2 ** 60 + 12345, 2 ** 63 + 1025, MAX):
                yield case(chain, [token], {perp: (name, 6, mark, 7)}, {token: 5}, size=8)
                yield case(chain, [token], {perp: (name, 2, 7, mark)}, {token: 5}, size=2)
                yield case(chain, [token], {perp: (name, 0, 7, mark)}, {token: 5}, size=0)
            # What the spot metadata can look like: no pair, pairs in other quotes only, the order of pairs, and panics.
            good = {perp: (name, 2, 10 ** 6, 10 ** 6)}
            for row, pairs in (((2, 8, ()), ()), ((2, 8, (0,)), ((token, 7),)), ((2, 8, (1, 0)), ((token, 7), (token, 0))),
                               ((2, 8, (0, 1)), ((0, 0), (token, 0))), ((2, 8, (1, 0)), ((0, 0), (token, 0))), ((2, 8, (2,)), ((token, 0),)),
                               ((2, 8, (1, 5)), ((token, 7), (token, 0))), ((2, 8, (0,)), ((10 ** 6, 0),)), ((9, 8, (0,)), ((token, 0),)),
                               ((8, 8, (0,)), ((token, 0),)), ((2, 3, (0,)), ((token, 0),))):
                yield case(chain, [token], good, {token: 10 ** 8}, other={token: row}, pairs=pairs)
                yield case(chain, [token], {}, {}, other={token: row}, pairs=pairs)
            for wei in (2, 1, 20, 21, 22, 255):  # the decimals of token 0 count, not those of the token
                yield case(chain, [token], good, {token: 10 ** 8}, other={0: (0, wei, ())})
            yield case(chain, [], good, {token: 10 ** 8}, reserves={token: reserve()})  # past the end of the table
            yield case(chain, [], {}, {token: 10 ** 8}, reserves={token: reserve()})
    # The two bounds, compared as doubles, and in this order.
    px = 100 * 10 ** 6
    stable = SPOT_ONLY[MAINNET][0]
    for low, high in ((0, 0), (px - 1, 0), (px, 0), (px + 1, 0), (0, px - 1), (0, px), (0, px + 1), (px + 5, px - 5), (px + 5, px + 3),
                      (px - 5, px - 7), (1, MAX), (MAX, 1), (MAX, 0), (0, 1)):
        yield case(MAINNET, [stable], prices={stable: px}, reserves={stable: reserve(7, low, high)})
        yield case(MAINNET, [stable], prices={stable: 0}, reserves={stable: reserve(7, low, high)})
        yield case(MAINNET, [stable], reserves={stable: reserve(7, low, high)})
    for big in (2 ** 53, 2 ** 53 + 1, 2 ** 60 + 1, MAX - 1, MAX):
        for more in (-2048, -2, -1, 0, 1, 2, 2048):
            bound = big + more
            if bound <= MAX:
                yield case(MAINNET, [stable], prices={stable: big}, reserves={stable: reserve(7, bound, 0)})
                yield case(MAINNET, [stable], prices={stable: big}, reserves={stable: reserve(7, 0, bound)})
    # Interest accrues first, for token 0 too, whether there is a price or not.
    for now in (NOW, base.THEN, (THEN[0], THEN[1] + 1, THEN[2]), (base.day(2027, 360), 0, 0)):
        for fee in (0, SCALE // 10, SCALE):
            yield case(MAINNET, [0, 150, stable], {159: ("HYPE", 2, 250000, 250000)}, {150: 25 * 10 ** 6}, now=now, fee=fee,
                       reserves={token: reserve(3, 1, ltv=SCALE // 2, clock=THEN) for token in (0, 150, stable)})
    # Both kinds of map at several sizes.
    for count in (5, 6, 11, 12, 13, 40):
        tokens = [10 * at for at in range(count)]
        yield case(MAINNET, tokens, {159: ("HYPE", 2, 1, 1)}, {token: token % 7 for token in tokens if token % 3}, now=NOW,
                   reserves={token: reserve(token + 1, clock=THEN) for token in tokens})
    rng = random.Random(369)
    for _ in range(400):
        chain = rng.choice((LOCAL, TESTNET, MAINNET, MAINNET))
        rows = {token: (perp, name, decimals) for token, perp, name, decimals in LISTED[chain]}
        tokens, perps, prices, size = [0, *rows, *SPOT_ONLY[chain]], {}, {}, rng.randrange(6)
        worth = 10 ** rng.uniform(-3, 5)
        for token in tokens:
            near = [worth * rng.uniform(0.985, 1.005) for _ in range(3)]
            if rng.random() < 0.9:
                prices[token] = raw(near[0], 8 - size)
            if token in rows:
                perp, name, decimals = rows[token]
                perps[perp] = (name, decimals, *(min(MAX, raw(value, 6 - decimals)) for value in near[1:]))
        yield case(chain, tokens, perps, prices, rng.choice((None, *rows)), rng.uniform(0.99, 1.01), worth * rng.uniform(0.98, 1.02), size=size,
                   reserves={token: reserve(9, *(rng.choice((0, raw(worth * rng.uniform(0.98, 1.02), 8 - size))) for _ in range(2)))
                             for token in tokens})


def due_cases():
    for now, ms in ((NOW, None), ((base.day(1970, 1), 0, 0), 0), ((base.day(1970, 1), 2, 999999999), 2999), ((base.day(1969, 365), 86399, 0), 0),
                    ((base.day(1970, 1), 3, 0), 3000), ((base.day(-5 & 0x7FFFF, 3), 1, 0), 0), ((base.day(2024, 366), 86399, 1999999999), None),
                    ((base.day(2026, 1), 0, 999999), None), ((base.day(0, 60), 5, 5), 0)):
        for interval in (0, 1, 999, 1000, 3000, 2 ** 32 - 1, 2 ** 32, 2 ** 40, MAX):
            first = 0 if ms is None else ms
            for last in sorted({0, 1, 2, 3, MAX, first // interval if interval else 0, 589000000}):
                yield now, interval, last
    rng = random.Random(720)
    for _ in range(300):
        year, ordinal = rng.randrange(1900, 2400), rng.randrange(1, 366)
        seconds, interval = rng.randrange(86400), rng.choice((1000, 3000, 60000))
        days = 365 * (year - 1) + (year - 1) // 4 - (year - 1) // 100 + (year - 1) // 400 + ordinal - 719163
        current = max(0, (days * 86400 + seconds) * 1000) // interval
        yield (base.day(year, ordinal), seconds, rng.randrange(10 ** 9)), interval, max(0, current + rng.randrange(-1, 2))


def joined(values):
    return "/".join("-" if value is None else str(value) for value in values)


def shown_reserves(reserves):
    """Only the price and its bounds for a reserve that is otherwise as `reserve` makes it."""
    return " ".join("%d:%s" % (key, joined((row[1], *row[5:7]) if row == reserve(row[1], *row[5:7]) else row))
                    for key, row in sorted(reserves.items())) or "-"


def refresh_rows(rig, layouts=(0, 1)):
    for case in cases():
        chain, now, fee, usdt, native_px, native, tokens, pairs, prices, (index, count, contexts, known), reserves = case
        result = base.agree(rig.refresh(case, layout) for layout in layouts)
        shown = [str(len(tokens))]  # rows of 8/8 without pairs are left out
        shown += ["%d:%d/%d/%s" % (at, size, wei, "+".join(map(str, spots))) for at, (size, wei, spots) in enumerate(tokens)
                  if spots or (size, wei) != (8, 8)]
        perps = ["%d:%d:%d" % (index, count, contexts)]
        perps += ["%d:%s/%s" % (at, row[0], joined(row[1:])) for at, row in sorted(known.items())]
        yield "\t".join((str(chain), joined(now), str(fee), "%x" % usdt, "%x" % native_px, joined([native]), " ".join(shown),
                         " ".join("%d/%d" % pair for pair in pairs) or "-", " ".join("%d:%d" % row for row in sorted(prices.items())) or "-",
                         " ".join(perps), shown_reserves(reserves), *result))


def due_rows(rig, _=None):
    for case in due_cases():
        yield "\t".join((joined(case[0]), str(case[1]), str(case[2]), rig.due(case)))


TABLES = {
    DATA / "oracle_refresh.tsv": ("chain\tnow\tfee\tusdt_usdc\tnative_px\tnative\ttokens\tpairs\tprices\tperps\treserves\tafter\tfindings", refresh_rows),
    DATA / "borrow_lend_due.tsv": ("now\tinterval\tlast\tdue_and_last", due_rows),
}

CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x369A6A8, 0x74, 0x75),  # token 0 gets no price
    (0x369A890 + 3, 0x03, 0x04),  # the tokens with a perp, and their perps
    (0x369A8FE + 3, 0x01, 0x02),
    (0x369A904 + 3, 0x51, 0x50),
    (0x369A8E4 + 3, 0x96, 0x97),
    (0x369A8ED + 3, 0xC5, 0xC4),
    (0x369A91F + 1, 0x9F, 0x9E),
    (0x369A926 + 1, 0x7D, 0x7E),
    (0x369A92D + 1, 0x87, 0x86),
    (0x369A90D + 3, 0xB4, 0xB5),  # the tokens with only a spot price
    (0x369A8B1 + 7, 0x03, 0x01),
    (0x369A8C5 + 3, 0x9B, 0x9A),
    (0x369AAF0 + 3, 0x0C, 0x0D),
    (0x369AAF9 + 3, 0x68, 0x69),
    (0x369A93B + 1, 0x94, 0x95),  # the first DEX
    (0x369A946 + 1, 0x92, 0x96),  # enough perps
    (0x369A985 + 5, 0x04, 0x05),  # the length of HYPE and PURR
    (0x369A9A5, 0x74, 0x75),  # they are not converted
    (0x369A9B5, 0x75, 0x74),
    (0x369A9FB + 4, 0x20, 0x00),  # the mark price
    (0x369AC4D + 4, 0x00, 0x20),  # the oracle price
    (0x369A976 + 1, 0x94, 0x95),  # the native token
    (0x369AA8F + 5, 0xB8, 0x48),  # its price
    (0x369AA98 + 5, 0x48, 0xB8),  # which is converted
    (0x369AB5F + 3, 0x03, 0x02),  # three prices are expected
    (0x369AD26 + 3, 0x01, 0x00),  # or one
    (0x369ADAF + 5, 0xF8, 0xF0),  # the range is up to the last price
    (0x369ADEE + 4, 0xC2, 0xCA),  # its limit
    (0x369ADF6 + 1, 0x96, 0x92),  # a ratio of exactly the limit
    (0x369ADF9 + 4, 0x02, 0x03),  # not checked on testnet
    (0x369AF0A, 0x74, 0x75),  # no lower bound
    (0x369AF62, 0x76, 0x72),  # a price at the lower bound
    (0x369AF6E, 0x74, 0x75),  # no upper bound
    (0x369AFC6, 0x76, 0x77),  # a price at the upper bound
    (0x369AFCB + 3, 0x10, 0x18),  # where the price goes
    (0x369F8CA + 5, 0x00, 0x07),  # a pair quoted in token 0
    (0x369F8DD + 3, 0x49, 0x48),  # decimals of token 0
    (0x369F8E8 + 3, 0x48, 0x49),  # and of the base token
    (0x369F8FB + 1, 0x02, 0x00),  # rounding
    (0x452AFD6 + 4, 0xF8, 0x00),  # the two prices in the middle
    (0x452AFE8 + 1, 0xD1, 0xC1),
    (0x2BE7A55 + 3, 0xE8, 0xE9),  # milliseconds
    (0x2BE7A64 + 2, 0x4F, 0x4C),  # the clock is not below zero
    (0x2BE7A91, 0x77, 0x73),  # once in each interval
    (0x2BE7AA8 + 1, 0x86, 0x82),  # the same, where the division has 32 bits
    (0x2BE7AAE + 3, 0x20, 0x18),  # where the number of the interval goes
)


def control(image, address, original, replacement, tables):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
    path = list(TABLES)[DUE <= address < RUN]
    changed, stopped = None, None  # the first row that changes is enough, in one layout
    try:
        found = zip(tables[path], TABLES[path][1](Rig(image, {address: replacement}), (0,)))
        changed = next((at for at, (want, got) in enumerate(found) if want != got), None)
    except (x.Halt, x.EvidenceError, x.Panicked, ValueError, KeyError, struct.error) as error:
        stopped = str(error).split(":")[0] or type(error).__name__
    if changed is None and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "rows": path.name, "first_row_changed": changed, "stopped": stopped}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    relative = image.relative()
    if any(relative.get(slot) != target for slot, target in SLOTS.items()):
        raise x.EvidenceError("slot binding moved")
    rig = Rig(image)
    tables = {path: list(rows(rig)) for path, (_, rows) in TABLES.items()}
    files = {path: header + "\n" + "\n".join(tables[path]) + "\n" for path, (header, _) in TABLES.items()}
    controls = [control(image, *row, tables) for row in CONTROLS]
    bodies = {}
    for start in (REFRESH, PX, ITERATE, MEDIAN, FIND, DUE):
        start, end = (DUE, RUN) if start == DUE else image.exact_fde(start)
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in rig.seen]}
    result = json.dumps({"target_sha256": x.SHA256, "bodies": bodies, "controls": controls, "rows": {
        str(path.relative_to(ROOT)): {"count": len(tables[path]), "sha256": hashlib.sha256(table.encode()).hexdigest()}
        for path, table in files.items()}}, indent=1) + "\n"
    if write:
        for path, table in files.items():
            path.write_text(table)
        RESULT.write_text(result)
    elif RESULT.read_text() != result or any(path.read_text() != table for path, table in files.items()):
        raise x.EvidenceError("stored rows or result differ")
    for path in files:
        print("%s: %d rows" % (path.relative_to(ROOT), len(tables[path])))
    for start, body in bodies.items():
        print("%s: %d/%d instructions interpreted" % (start, body["instructions"] - len(body["not_executed"]), body["instructions"]))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
