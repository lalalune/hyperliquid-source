#!/usr/bin/env python3
"""RE-010: interpret how node #115 withdraws what the backstop liquidator has supplied to borrow-lend.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x2a890d0 from entry to return with everything below
it left in place except the credit of the spot balance 0x3bfa910, and the account value 0x2bbc750 on its own.

    python3 research/work-items/RE-010-node115-backstop-withdrawal/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-backstop-withdrawal/verify.py --write   # regenerate the rows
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
    "backstop_trading_115", PACKET.parent / "RE-010-node115-backstop-trading/verify.py")
trading = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trading)
votes, text, upsert, words = trading.votes, trading.text, trading.upsert, trading.words
MAX, STATE, SYSTEM, OWN, SCALE = trading.MAX, trading.STATE, trading.SYSTEM, trading.OWN, trading.SCALE
RESERVES, USERS, POSITION_NODE = trading.RESERVES, trading.USERS, trading.POSITION_NODE

DATA = ROOT / "src/exchange/tests/data"
RESULT = PACKET / "verification.json"
WITHDRAW, CALCULATE, PLAN, LARGEST, VALUES, APPLY = 0x2A890D0, 0x27622F0, 0x2BB52A0, 0x2BBA100, 0x2BBC750, 0x2A89500
CREDIT = 0x3BFA910  # hook
BODIES = (WITHDRAW, CALCULATE, PLAN, LARGEST, VALUES, APPLY)
SLOTS = {0x64E7830: 0x36A0040, 0x64E7838: 0x36945B0, 0x64E7828: 0x36A0200, 0x64E6498: 0x369A210, 0x64E7168: 0x3C49360,
         0x64E7198: 0x36A0D80, 0x64E71B8: trading.VALUE}
CLOCK, PRICES, FEE, META = STATE + 0x60, STATE + 0x318, RESERVES + 0x20, STATE + 0x90
PRICE_NODE, USER_NODE = (0, 8, 0x60, 8, 0xB8, 0xC0), (0, 0x270, 8, 0x38, 0x34C, 0x350)
CARRIED = bytes(range(0x41, 0x59))  # the rest of the user's row
# LTV, oracle price, cash, realized fee, pending fee, then total and index of the borrow and supply sides, and the curve
FIELDS = (0x08, 0x10, 0x18, 0x20, 0x28, 0x40, 0x58, 0x60, 0x78, 0x80, 0x88, 0x90, 0x98)
TOKENS = trading.DECIMALS


class Rig(trading.Rig):
    under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics.update(trading.STATICS)
        del self.calls[WITHDRAW]
        self.calls[CREDIT] = self.credit
        if Rig.under is None:
            Rig.under = text.closure(image, BODIES, {*self.slots, *self.calls, text.UNWIND})
        self.real = self.real | Rig.under

    def credit(self, m):
        if (m.regs[x.RDI], m.regs[x.RCX] & 0xFF) != (STATE + 0x80, 0) or m.memory.bytes_at(m.regs[x.RSI], 20) != SYSTEM:
            raise x.Halt("unexpected spot credit")
        self.credits.append("%d:%d:%d" % tuple(m.regs[r] for r in (x.RDX, x.R8, x.R9)))

    def walk(self, at, layout, key=8):
        """The (address of the value, key) entries of a map and the allocations that hold them."""
        memory = self.memory
        parent, keys, values, size, tail, edges = layout
        first, pointer, third, count = (memory.read(at + 8 * word, 8) for word in range(4))
        if first != upsert.NICHE:
            pad = key + 7 & ~7
            rows = [pointer + (third + index) % first * (pad + size) for index in range(count)]
            return [(row + pad, memory.bytes_at(row, key)) for row in rows], {pointer} if first else set()
        nodes = set()

        def inner(node, height):
            nodes.add(node)
            length = memory.read(node + tail + 2, 2)
            for index in range(length + 1):
                if height:
                    yield from inner(memory.read(node + edges + 8 * index, 8), height - 1)
                if index < length:
                    yield node + values + size * index, memory.bytes_at(node + keys + key * index, key)

        found = list(inner(pointer, third)) if pointer else []
        if len(found) != count:
            raise x.Halt("map length does not match its entries")
        return found, nodes

    def place_users(self, value, layout):
        """The liquidator's row, if any, after those of other users: a small tree, a ring, or a tree of two levels."""
        memory = self.memory
        others = 1 if layout < 2 else 40
        rows = [(bytes([0xAA] * 19 + [at]), words(1, 8, 0, 0) + bytes(0x18)) for at in range(others)]
        rows += [(SYSTEM, value)] * (value is not None)
        if layout == 1:
            self.ring(USERS, [key + bytes(4) + data for key, data in rows], 0x50, 3, 2)
            return
        parent, keys, values, size, tail, edges = USER_NODE

        def node(items, inner):
            base = self.take(edges + 96 * inner)
            memory.write(base + parent, 8, 0)
            memory.write(base + tail + 2, 2, len(items))
            for at, (key, data) in enumerate(items):
                memory.put_bytes(base + keys + 20 * at, key)
                memory.put_bytes(base + values + size * at, data)
            return base

        if layout == 0:
            root = node(rows, False)
        else:
            root = node(rows[8::9], True)
            for edge in range(len(rows) // 9 + 1):
                child = node(rows[9 * edge:9 * edge + 8], False)
                memory.write(child + parent, 8, root)
                memory.write(child + tail, 2, edge)
                memory.write(root + edges + 8 * edge, 8, child)
        memory.put_bytes(USERS, words(upsert.NICHE, root, layout // 2, len(rows)))

    def state(self):
        """Reserves and the liquidator's row with the allocations behind them, and the state outside those maps."""
        memory = self.memory
        rows, nodes = self.walk(RESERVES, upsert.RESERVE_NODE)
        reserves = [(int.from_bytes(key, "little"), memory.bytes_at(at, 0xB0)) for at, key in rows]
        users, more = self.walk(USERS, USER_NODE, 20)
        nodes, own = nodes | more, None
        for at, key in users:
            if key == SYSTEM:
                rows, more = self.walk(at, POSITION_NODE)
                nodes, own = nodes | more, {int.from_bytes(k, "little"): struct.unpack("<4Q", memory.bytes_at(v, 0x20)) for v, k in rows}
                if memory.bytes_at(at + 0x20, 0x18) != CARRIED:
                    raise x.Halt("the rest of the user's row changed")
            elif memory.bytes_at(at, 0x38) != words(1, 8, 0, 0) + bytes(0x18):
                raise x.Halt("another user changed")
        rest = bytearray(memory.bytes_at(STATE, votes.STATE_SIZE))
        for at in (RESERVES, USERS):  # an insertion may turn a small tree into a ring, or a large ring into a tree
            rest[at - STATE:at - STATE + 0x20] = bytes(0x20)
        return reserves, own, [key for _, key in users], set(self.live) - nodes, rest

    def setup(self, tokens, positions, reserves, layout):
        self.begin()
        self.take(0x1000)
        self.credits, self.reports = [], 0
        self.place_meta([(size, wei, ()) for size, wei in tokens], text.PAIRS)
        rows = []
        for key, (fields, clock) in sorted(reserves.items()):
            data = bytearray(upsert.neighbour(key))
            data[:8] = words(fields[0] is not None)
            for at, value in zip(FIELDS, fields):
                data[at:at + 8] = words(value or 0)
            data[0xA0:0xAC] = struct.pack("<3I", *clock)
            rows.append(words(key) + bytes(data))
        self.place(RESERVES, rows, 0xB0, upsert.RESERVE_NODE, layout)
        self.place(OWN, [words(key, *row) for key, row in sorted((positions or {}).items())], 0x20, POSITION_NODE, layout)

    def value(self, case, layout):
        tokens, positions, reserves, excluded = case
        self.setup(tokens, positions, reserves, layout)
        kept = set(self.live)
        try:
            self.run(VALUES, {x.RDI: text.OUT, x.RSI: OWN, x.RDX: RESERVES, x.RCX: META, x.R8: excluded is not None,
                              x.R9: excluded or 0})
        except x.Panicked as stop:
            return "panic:%s" % stop
        self.finish(kept)
        failed, status = self.memory.bytes_at(text.OUT, 2)
        if failed:
            return str(status)
        return "ok:" + "/".join(str(self.memory.read(text.OUT + 8 * at, 8)) for at in range(1, 7))

    def withdraw_one(self, case, layout):
        token, amount, tokens, positions, reserves, now, fee, price = case
        self.setup(tokens, positions, reserves, layout % 2)
        memory = self.memory
        self.place_users(None if positions is None else memory.bytes_at(OWN, 0x20) + CARRIED, layout)
        memory.write(FEE, 8, fee)
        memory.put_bytes(CLOCK, struct.pack("<3I", *now))
        prices = [words(*row) for row in sorted({77: 0x1234, **({} if price is None else {token: price})}.items())]
        self.place(PRICES, prices, 8, PRICE_NODE, layout % 2)
        context = text.OUT
        memory.put_bytes(context, words(STATE) + SYSTEM)
        before = self.state()
        if before[1] != positions:
            raise x.Halt("positions not placed")
        try:
            result = self.run(WITHDRAW, {x.RDI: context, x.RSI: token, x.RDX: amount is not None, x.RCX: amount or 0}) & 0xFF
        except x.Panicked as stop:
            return "panic:%s" % stop, "-", "-", "-"
        except x.Halt as stop:  # a price of zero divides by zero in the least amount
            if not str(stop).startswith("division by zero"):
                raise
            return "panic:zero price", "-", "-", "-"
        stored, own, *rest = self.state()
        if rest != list(before[2:]) or [key for key, _ in stored] != [key for key, _ in before[0]]:
            raise x.Halt("the state changed outside the reserve and the position")
        changed = position = "="
        for (key, old), (_, new) in zip(before[0], stored):
            if old == new:
                continue
            masked = bytearray(new)
            for at in FIELDS:
                masked[at:at + 8] = old[at:at + 8]
            masked[0xA0:0xB0] = old[0xA0:0xB0]  # the clock, then padding
            if key != token or masked != old:
                raise x.Halt("another reserve field changed")
            changed = shown_reserve(fields_of(new))
        if own != positions:
            if {k: v for k, v in own.items() if k != token} != {k: v for k, v in positions.items() if k != token}:
                raise x.Halt("another position changed")
            position = joined(own[token])
        return str(result), " ".join(self.credits) or "-", changed, position


def fields_of(data):
    values = [int.from_bytes(data[at:at + 8], "little") for at in FIELDS]
    return (values[0] if data[0] else None, *values[1:]), struct.unpack_from("<3I", data, 0xA0)


def shown_reserve(reserve):
    fields, clock = reserve
    return "/".join("-" if value is None else str(value) for value in (*fields, *clock))


def day(year, ordinal):
    return year << 13 | ordinal << 4


E8 = 10 ** 8
CURVE = (0, SCALE, SCALE // 20, 8 * SCALE // 10)
THEN, NOW = (day(2026, 350), 1000, 5), (day(2026, 351), 2000, 7 * 10 ** 8)
NAMES = ("ltv", "px", "cash", "paid", "pending", "borrowed", "borrow_index", "supplied", "supply_index", "base", "top", "mid", "kink")
PLAIN = dict(zip(NAMES, (None, 100000, 700 * E8, 0, 0, 300 * E8, SCALE, 1000 * E8, SCALE, *CURVE)))


def pool(clock=THEN, **changes):
    return tuple({**PLAIN, **changes}[name] for name in NAMES), clock


def pools(**special):
    """Reserves of six tokens; `t2=...` replaces that of token 2."""
    rows = {0: pool(ltv=None), 1: pool(ltv=SCALE // 2), 2: pool(), 3: pool(ltv=4 * SCALE // 5), 4: pool(ltv=SCALE // 4), 5: pool()}
    rows.update({int(name[1:]): row for name, row in special.items()})
    return {token: row for token, row in rows.items() if row}


def value_cases():
    own = {0: (1, 20 * E8, 2, 0), 1: (3, 0, 4, 50 * E8), 2: (5, E8, 6, 30 * E8), 3: (7, 0, 8, 9 * 10 ** 9 + 1)}

    def case(positions, tokens=TOKENS, excluded=None, **special):
        return tokens, positions, pools(**special), excluded

    yield case({})
    for excluded in (None, 0, 1, 2, 3, 5):
        yield case(own, excluded=excluded)
    # The three weights, around one half and at the ends. Weights above one are not excluded here.
    for ltv in (0, 1, 2, 3, SCALE // 5, SCALE // 2 - 2, SCALE // 2 - 1, SCALE // 2, SCALE // 2 + 1, SCALE - 1, SCALE, SCALE + 1,
                2 * SCALE, 10 ** 18, MAX - SCALE, MAX - 1, MAX):
        for supply in (0, 1, 10 ** 12 + 7, 10 ** 14):
            for px in (1, 99999, 10 ** 7):
                yield case({1: (0, E8, 0, supply)}, t1=pool(ltv=ltv, px=px))
    for ltv in (None, SCALE // 3, 4 * SCALE):
        for borrow, supply in ((0, MAX), (MAX, 0), (1, 1), (MAX, MAX), (0, 10 ** 18), (10 ** 18, 0)):
            for index in (0, 1, SCALE - 1, SCALE + 1, 3 * SCALE, MAX):
                yield case({2: (0, borrow, 0, supply), 3: (0, 1, 0, 1)}, t2=pool(ltv=ltv, borrow_index=index, supply_index=index, px=1))
            yield case({2: (0, borrow, 0, supply)}, t2=pool(ltv=ltv, px=10 ** 9))
    for gone in range(4):
        yield case(own, **{"t%d" % gone: None})
        yield case({**own, 3: (0, 0, 0, MAX)}, **{"t%d" % gone: None}, t3=pool(supply_index=3 * SCALE)) if gone != 3 else case(own, t3=None)
    count = 70  # trees of two levels
    yield (((2, 2),) * count, {t: (0, 10 ** 12 + t, 0, 10 ** 13 - t) for t in range(count)},
           {t: pool(ltv=SCALE // 3 if t % 2 else None) for t in range(count)}, None)
    for decimals in ((8, 7), (0, 20)):
        yield case(own, tokens=(*TOKENS[:1], decimals, *TOKENS[2:]))
    for count in range(4):
        yield case(own, tokens=TOKENS[:count])
    rng = random.Random(7501)
    for _ in range(150):
        rows = {t: pool(ltv=rng.choice((None, rng.randrange(SCALE + 1))), px=rng.randrange(1, 10 ** 8),
                        borrow_index=SCALE + rng.randrange(SCALE), supply_index=SCALE + rng.randrange(SCALE)) for t in range(6)}
        held = {t: tuple(rng.randrange(10 ** rng.randrange(1, 14)) for _ in range(4)) for t in range(6) if rng.random() < 0.7}
        yield TOKENS, held, rows, rng.choice((None, rng.randrange(6)))


def withdraw_cases():
    def case(token=2, amount=None, positions=None, tokens=TOKENS, now=NOW, fee=SCALE // 10, price=777, others=True, **special):
        held = {1: (1, 2, 3, 4)} if others else {}
        held.update(positions if positions is not None else {token: (11, 12, 50 * E8, 60 * E8)})
        return token, amount, tokens, held, pools(**special), now, fee, price

    for token in range(6):
        for price in (None, 0, 5):
            for amount in (None, 5 * E8):
                yield case(token, amount, price=price)
    for amount in (None, 0, 1, E8):
        token, _, tokens, _, rows, now, fee, price = case()
        yield token, amount, tokens, None, rows, now, fee, price  # no row for the liquidator
        yield token, amount, tokens, {}, rows, now, fee, price
        yield case(amount=amount, positions={})
        yield case(amount=amount, positions={2: (0, 5, 0, 0)})
        yield case(amount=amount, t2=None)
        yield case(amount=amount, t1=None)  # a reserve missing for another position
        yield case(amount=amount, others=False)
    # An amount given has to be what is withdrawn.
    for amount in (0, 1, 2, 60 * E8 - 1, 60 * E8, 60 * E8 + 1, 700 * E8, 701 * E8, MAX // SCALE, MAX):
        for index in (SCALE, SCALE + 7, 3 * SCALE // 2, SCALE // 2):
            yield case(amount=amount, t2=pool(supply_index=index))
    # How much can be withdrawn: what is held, rounded up, the cash, and the least amount that may remain.
    least = {1: 10 ** 11, 2: 10 ** 9}
    for shares in (1, 2, 7, 10 ** 9 - 1, 10 ** 9, 10 ** 9 + 1, 10 ** 10 + 3):
        for index in (1, SCALE - 1, SCALE, SCALE + 1, SCALE + 12345, 3 * SCALE // 2 + 1, 7 * SCALE):
            yield case(positions={2: (0, 0, 1000, shares)}, t2=pool(supply_index=index, supplied=10 ** 12, borrowed=0))
    for token, smallest in least.items():
        for short in (0, 1, 2, smallest // 2, smallest - 1, smallest, smallest + 1, 2 * smallest):
            for index in (SCALE, 3 * SCALE // 2 + 1):
                held = 10 ** 12
                cash = held * index // SCALE - short
                for px in (100000, 33333):
                    row = pool(ltv=SCALE // 2, cash=cash, supply_index=index, supplied=2 * 10 ** 12, borrowed=10 ** 12, px=px,
                               borrow_index=2 * index)
                    yield case(token, positions={token: (5, 6, 10 ** 12, held)}, **{"t%d" % token: row})
    # At this price the least amount is 7 times `stay`, so exactly that can remain.
    stay = 99900099901 // 7
    for short in (-1, 0, 1):
        row = pool(px=1001, supply_index=7 * SCALE, cash=7 * 500 + 3, supplied=2 * stay, borrowed=20 * stay)
        yield case(positions={2: (0, 0, 9, stay + 501 - short)}, t2=row)
    for cash in (0, 1, 2, 100, 101, 1000):
        for shares in (1000, 10 ** 12):
            yield case(positions={2: (0, 0, 9, shares)}, t2=pool(cash=cash))
            yield case(positions={2: (0, 0, 9, shares)}, t2=pool(cash=cash, px=10 ** 14))
    for px in (0, 1, 2, 10 ** 6, 10 ** 17, MAX):
        for amount in (None, E8):
            yield case(amount=amount, t2=pool(px=px))
            yield case(amount=amount, positions={}, t2=pool(px=px))
    # Indexes and totals at their limits, and an account whose value fails although it decides nothing.
    for index in (0, 1, 1000, SCALE * 10 ** 5, MAX):
        for shares in (0, 1, 60 * E8, MAX):
            for amount in (None, 1, 10 ** 6, MAX):
                yield case(amount=amount, positions={2: (0, 0, 8, shares)}, t2=pool(supply_index=index, supplied=MAX // 2, px=1))
    for change in ({"supplied": 60 * E8 - 1}, {"supplied": 5 * E8}, {"supplied": 0}, {"borrowed": 10 ** 12}, {"pending": 5 * E8},
                   {"paid": 3, "pending": 4}, {"paid": MAX}, {"paid": MAX - 700 * E8}, {"paid": MAX - 700 * E8 - 1}, {"pending": MAX},
                   {"borrowed": MAX, "borrow_index": MAX}, {"borrowed": 0}, {"cash": 400 * E8}, {"cash": MAX}, {"cash": MAX, "paid": 1},
                   {"cash": 700 * E8, "borrowed": 300 * E8 + 1}, {"cash": 5 * E8 - 1}, {"cash": 5 * E8},
                   {"cash": 60 * E8, "pending": 70 * E8, "borrowed": 1100 * E8}):
        for amount in (None, 5 * E8, 60 * E8):
            yield case(amount=amount, t2=pool(**change))
    for positions in ({3: (0, 0, 0, MAX)}, {3: (0, MAX, 0, 0)}):
        for index in (SCALE, 2 * SCALE):
            for amount in (None, E8):
                yield case(amount=amount, positions={2: (0, 0, 5, 9 * E8), **positions},
                           t3=pool(supply_index=index, borrow_index=index))
    # Too few shares in the pool for all or 0.99 of it. A total of 54 * E8 allows exactly 0.9.
    for supplied in (594 * E8 // 10, 594 * E8 // 10 - 1, 59 * E8, 54 * E8, 54 * E8 - 1):
        yield case(t2=pool(supplied=supplied))
    # The checks after the shares are taken: the value before overflows, and assets fall behind debts that saturate.
    for amount in (None, 1, 5 * E8):
        yield case(amount=amount, positions={2: (0, 0, 5, MAX)}, t2=pool(supply_index=2 * SCALE, cash=2000 * E8))
        yield case(amount=amount, t2=pool(cash=MAX - 10, borrowed=20, pending=MAX))
    # Interest after the withdrawal. The clock may stand still, go back, or jump more than a year.
    for now in (THEN, (THEN[0], THEN[1], THEN[2] + 1), (THEN[0], THEN[1] + 1, 0), (day(2026, 349), 0, 0), (day(2027, 350), 0, 0),
                (day(2028, 1), 0, 0)):
        for fee in (0, SCALE // 10, SCALE, SCALE + 1, MAX):
            for amount in (None, 5 * E8):
                yield case(amount=amount, now=now, fee=fee, t2=pool(borrowed=900 * E8, pending=3 * E8, cash=200 * E8))
    # The last holder leaves.
    for pending in (0, 3):
        yield case(positions={2: (0, 0, 8, 1000 * E8)}, t2=pool(cash=1000 * E8 + pending, borrowed=0, pending=pending))
    for decimals in ((8, 7), (0, 19), (0, 20)):
        for at in (0, 1, 2):
            for amount in (None, E8):
                for others in (True, False):
                    yield case(amount=amount, tokens=(*TOKENS[:at], decimals, *TOKENS[at + 1:]), others=others, price=None)
    for count in (2, 3):
        for amount in (None, E8):
            yield case(amount=amount, tokens=TOKENS[:count])
            yield case(amount=amount, tokens=TOKENS[:count], positions={}, others=False)
    many = ((2, 8),) * 80
    for count in (12, 63, 64, 65, 80):  # larger maps
        for amount in (None, 7):
            yield (5, amount, many, {t: (t, 0, t + 1, 10 ** 12 + t) for t in range(count)}, {t: pool() for t in range(count)},
                   NOW, 0, 777)
    rng = random.Random(890)
    for _ in range(400):
        index, borrow_index = SCALE + rng.randrange(SCALE), SCALE + rng.randrange(SCALE)
        supplied = rng.randrange(1, 10 ** rng.randrange(2, 16))
        borrowed = rng.randrange(supplied * index // borrow_index + 1)
        equal = -(-supplied * index // SCALE) - borrowed * borrow_index // SCALE
        held = min(supplied, rng.randrange(10 ** rng.randrange(1, 16)))
        row = pool(borrowed=borrowed, supplied=supplied, supply_index=index, borrow_index=borrow_index, px=rng.randrange(1, 10 ** 7),
                   cash=equal + rng.choice((0, 0, rng.randrange(10 ** 9))), pending=rng.choice((0, 0, rng.randrange(10))),
                   base=rng.randrange(SCALE // 10), paid=rng.randrange(10 ** 9))
        amount = rng.choice((None, None, rng.randrange(held * index // SCALE + 2)))
        yield case(amount=amount, positions={2: (rng.randrange(99), rng.randrange(99), rng.randrange(10 ** 12), held)}, t2=row,
                   fee=rng.randrange(SCALE))


def shown(rows, entry):
    return "none" if rows is None else " ".join("%d:%s" % (key, entry(row)) for key, row in sorted(rows.items())) or "-"


def joined(row):
    return "/".join(map(str, row))


def agree(found):
    found = set(found)
    if len(found) != 1:
        raise x.EvidenceError("map layouts disagree: %s" % found)
    return found.pop()


def value_rows(rig):
    for case in value_cases():
        tokens, positions, reserves, excluded = case
        result = agree(rig.value(case, layout) for layout in (0, 1))
        picked = {token: row for token, row in reserves.items() if token in positions}  # only these are read
        yield "\t".join((shown(dict(enumerate(tokens)), joined), shown(positions, joined), shown(picked, shown_reserve),
                         "-" if excluded is None else str(excluded), result))


def withdraw_rows(rig):
    for case in withdraw_cases():
        token, amount, tokens, positions, reserves, now, fee, price = case
        result = agree(rig.withdraw_one(case, layout) for layout in (0, 1, 2))
        picked = {key: row for key, row in reserves.items() if key == token or key in (positions or {})}
        yield "\t".join((str(token), "max" if amount is None else str(amount), shown(dict(enumerate(tokens)), joined),
                         shown(positions, joined), shown(picked, shown_reserve), joined(now), str(fee),
                         "-" if price is None else str(price), *result))


TABLES = {
    DATA / "backstop_account_values.tsv": ("tokens\tpositions\treserves\texcluded\tresult", value_rows),
    DATA / "backstop_withdrawals.tsv": (
        "token\tamount\ttokens\tpositions\treserves\tnow\tfee\tprice\tresult\tcredit\treserve_after\tposition_after",
        withdraw_rows),
}
CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x2A892A9 + 1, 0x0C, 0x0D),  # status of an amount that is not met
    (0x2A89549 + 1, 0x84, 0x85),  # no price for a credit of token 0
    (0x2BB535C + 8, 0xEF, 0xEE),  # 0.99 of the largest amount
    (0x2BB537A + 8, 0xEC, 0xEB),  # 0.9 of it
    (0x2BB59E5 + 3, 0xFE, 0xFF),  # a refusal is tried again
    (0x2BB59F2 + 3, 0x03, 0x02),  # three attempts
    (0x2BB5756 + 1, 0x09, 0x0A),  # status of a token without a reserve
    (0x2BB5BEC + 1, 0x95, 0x94),  # the shares are rounded up
    (0x2BB5C0D + 2, 0x06, 0x07),  # status of an index of zero
    (0x2BB5C65 + 2, 0x05, 0x04),  # status when the pool's shares do not cover it
    (0x2BB5CEB + 2, 0x05, 0x04),  # status when its cash does not
    (0x2BB62E3 + 3, 0x20, 0x18),  # the fee rate
    (0x2BB66DD + 2, 0xF1, 0xC9),  # the pool's funds fall by the amount
    (0x2BBA366 + 1, 0x00, 0x01),  # the least amount that may remain
    (0x2BBA36E + 1, 0x01, 0x00),  # it is rounded up
    (0x2BBA5AF + 2, 0xC0, 0xC9),  # everything may be withdrawn
    (0x2BBA5D7 + 2, 0x95, 0x94),  # the shares left are rounded down
    (0x2BBA90D + 2, 0x95, 0x94),  # what is held is rounded up
    (0x2BBA93F + 2, 0x42, 0x47),  # the pool's cash bounds it
    (0x2BBAA1E + 1, 0x86, 0x82),  # exactly the least amount may remain
    (0x2BBAA6A + 2, 0x95, 0x94),  # the shares that stay are rounded up
    (0x2BBCA60 + 3, 0x00, 0x01),  # which tokens are collateral
    (0x2BBCAD9 + 2, 0x95, 0x94),  # debts are rounded up in wei
    (0x2BBCB01 + 1, 0x01, 0x00),  # and in value
    (0x2BBCB43 + 1, 0x94, 0x95),  # the token that is not weighted
    (0x2BBCB78 + 2, 0x00, 0x01),  # the third weight from one half
    (0x2BBCCD2 + 3, 0xC0, 0xC1),  # and below it
    (0x2BBCD9A + 4, 0x3F, 0x3E),  # the second weight from one half
    (0x2BBCDA4 + 3, 0x80, 0x81),  # and below it
)


def control(image, address, original, replacement, tables):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
    order = list(TABLES.items())[::1 if image.exact_fde(VALUES)[0] <= address < image.exact_fde(VALUES)[1] else -1]
    for path, (_, rows) in order:  # the first row that changes is enough
        changed, stopped = None, None
        try:
            found = zip(tables[path], rows(Rig(image, {address: replacement})))
            changed = next((at for at, (want, got) in enumerate(found) if want != got), None)
        except (x.Halt, x.EvidenceError, x.Panicked, ValueError, KeyError) as error:
            stopped = str(error).split(":")[0]
        if changed is not None or stopped:
            return {"va": hex(address), "from": original, "to": replacement, "rows": path.name, "first_row_changed": changed,
                    "stopped": stopped}
    raise x.EvidenceError("control %#x has no effect" % address)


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
    for start in BODIES:
        start, end = image.exact_fde(start)
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in rig.seen]}
    result = json.dumps({"target_sha256": x.SHA256, "bodies": bodies, "controls": controls, "rows": {
        str(path.relative_to(ROOT)): {"count": len(tables[path]), "sha256": hashlib.sha256(table.encode()).hexdigest()}
        for path, table in files.items()}}, indent=1) + "\n"
    if write:
        for path, table in files.items():
            path.write_text(table, encoding="utf-8")
        RESULT.write_text(result, encoding="utf-8")
    elif RESULT.read_text(encoding="utf-8") != result or any(path.read_text(encoding="utf-8") != table for path, table in files.items()):
        raise x.EvidenceError("stored rows or result differ")
    for path in files:
        print("%s: %d rows" % (path.relative_to(ROOT), len(tables[path])))
    for start, body in bodies.items():
        print("%s: %d/%d instructions interpreted" % (start, body["instructions"] - len(body["not_executed"]), body["instructions"]))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
