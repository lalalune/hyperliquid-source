#!/usr/bin/env python3
"""RE-010: interpret how the backstop liquidator of node #115 repays its debts and supplies what is left.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x2c37ee0 with the arguments of 0x2be7d17, from entry
to return, and then the whole step of RE-010-node115-borrow-lend-step with that call left in place.

    python3 research/work-items/RE-010-node115-backstop-repayment/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-backstop-repayment/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import importlib.util
import json
import multiprocessing
import os
import random
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SPEC = importlib.util.spec_from_file_location("borrow_lend_step_115", PACKET.parent / "RE-010-node115-borrow-lend-step/verify.py")
step = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(step)
steps, refresh, scan, base, trading, trades, text, words = (
    step.steps, step.refresh, step.scan, step.base, step.trading, step.trades, step.text, step.words)
MAX, STATE, SYSTEM, SCALE, E8, USERS = step.MAX, step.STATE, step.SYSTEM, step.SCALE, step.E8, step.USERS

DATA = ROOT / "src/exchange/tests/data"
ALONE, JOINED = DATA / "backstop_repayment.tsv", DATA / "borrow_lend_step_joined.tsv"
RESULT = PACKET / "verification.json"
PASS, EACH, OPERATE, CALCULATE, ATTEMPTS, ATTEMPT, SHARES = (
    0x2C37EE0, 0x2A88380, 0x2A8BC40, 0x2761FE0, 0x2BB48C0, 0x2BB98A0, 0x2BBF970)
LARGEST, EQUITY, APPLY, STORE, AVAILABLE, OWES, KEYS = 0x2BBA100, 0x36945B0, 0x2A892F0, 0x2A89500, 0x269B140, 0x369B360, 0x22B2750
BODIES = (PASS, EACH, OPERATE, CALCULATE, ATTEMPTS, ATTEMPT, SHARES, LARGEST, EQUITY, APPLY, STORE, AVAILABLE, OWES, KEYS)
MOVE, DROP_ERROR, HOLD, DEBIT, PRICE = 0x2A83EF0, 0x2AAE850, 0x3BF4B00, 0x3BFA910, 0x3C49360  # hooks
SLOTS = {0x64E5AF8: HOLD, 0x64E7168: PRICE, 0x64E64A0: 0x3BF4FA0, 0x64E6498: 0x369A210, 0x64E7830: 0x36A0040, 0x64E7838: EQUITY,
         0x64E7840: 0x36939F0, 0x64E7828: 0x36A0200, 0x64E7180: OWES, 0x64E7850: 0x369FF10, 0x64E7848: 0x36A0FE0}
SUCCESS, REFUSED = 0x1A2, 0xF1


class Rig(step.Rig):
    pass_under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        del self.calls[PASS]
        self.calls.update({MOVE: self.count_move, DROP_ERROR: self.refuse, DEBIT: self.change_balance})
        self.slots.update({HOLD: self.hold, PRICE: self.price})
        if Rig.pass_under is None:
            Rig.pass_under = text.closure(image, BODIES, {*self.slots, *self.calls, text.UNWIND})
        self.real = (self.real | Rig.pass_under) - {HOLD, PRICE, *self.calls}

    def count_move(self, m):
        """From spot to spot: the token twice as an index, two absent DEXes and no limit."""
        user, token, source, index = (m.regs[r] for r in (x.RDX, x.RCX, x.R8, x.R9))
        stack = [m.memory.read(m.regs[x.RSP] + at, 8) for at in (8, 0x18)]  # above the return address
        if m.regs[x.RSI] != STATE or self.user(user) != SYSTEM or (source, index, stack) != (0, token, [0, 0]):
            raise x.Halt("unexpected move")
        m.memory.write(m.regs[x.RDI], 2, SUCCESS)
        self.done.append("move:%d" % token)

    def refuse(self, m):
        at = m.regs[x.RDI]
        if m.memory.read(at, 2) != REFUSED:
            raise x.Halt("unexpected error")
        self.refusals.append(m.memory.read(at + 2, 1))

    def price(self, m):
        """The price that goes with a credit or debit, for a token without an entry at `+0x318`."""
        m.regs[x.RAX] = 0x4321 + m.regs[x.RSI]

    def hold(self, m):
        """Puts an amount on hold, which the debit takes from there."""
        if m.regs[x.RDI] != STATE + 0x80 or self.user(m.regs[x.RSI]) != SYSTEM:
            raise x.Halt("unexpected hold")
        token, amount = m.regs[x.RDX], m.regs[x.RCX]
        at = self.balance_at[token]
        total, held = m.memory.read(at, 8), m.memory.read(at + 8, 8)
        if held + amount > total or self.reserved:
            raise x.Halt("more than there is")  # 0x3bf4fa0 has checked the same before
        m.memory.write(at + 8, 8, held + amount)
        self.reserved = token, amount
        m.regs[x.RAX] = 0xABCD01

    def change_balance(self, m):
        if m.regs[x.RCX] & 0xFF == 0:
            return self.credit(m)
        if (m.regs[x.RDI], m.regs[x.RCX] & 0xFF) != (STATE + 0x80, 1) or self.user(m.regs[x.RSI]) != SYSTEM:
            raise x.Halt("unexpected spot debit")
        token, amount = m.regs[x.RDX], m.regs[x.R8]
        if m.regs[x.R9] != (self.case.get("prices", {}).get(token, 0x4321 + token) if token else 0):
            raise x.Halt("unexpected price")
        if self.reserved != (token, amount):
            raise x.Halt("not what was put on hold")
        at, self.reserved = self.balance_at[token], None
        m.memory.write(at + 8, 8, m.memory.read(at + 8, 8) - amount)
        self.done.append("debit:%d:%d" % (token, amount))
        self.move(token, -amount)

    def whole(self, case, layout):
        self.refusals, self.reserved = [], None
        return super().whole(case, layout)

    def alone(self, case, layout):
        memory, held = self.memory, case["held"]
        self.case, self.done, self.refusals, self.reserved = case, [], [], None
        self.prepare(case["tokens"], {} if held is None else {SYSTEM: held}, {}, layout)
        memory.statics.update(trading.STATICS)
        self.place_meta([(*row, ()) for row in case["tokens"]], text.PAIRS)
        self.place(base.PRICES, [], 8, base.PRICE_NODE, layout % 2)
        rows = [words(key) + refresh.FIELDS.pack(row[0] is not None, row[0] or 0, *row[1:]) + bytes(4)
                for key, row in sorted(case["reserves"].items())]
        self.place(base.RESERVES, rows, 0xB0, scan.upsert.RESERVE_NODE, layout // 2)
        if case["balances"] is None:
            memory.put_bytes(trading.BALANCES, words(8, 8, 0))
            self.balance_at = {}
        else:
            rows = [words(key, *row, 0x6666) for key, row in sorted(case["balances"].items())]
            self.place(base.OWN, rows, 0x18, trading.BALANCE_NODE, layout % 2)
            self.balance_at = {int.from_bytes(key, "little"): at for at, key in self.walk(base.OWN, trading.BALANCE_NODE)[0]}
            entry = self.take(0x70)
            memory.put_bytes(entry, memory.bytes_at(base.OWN, 0x20) + bytes(0x38) + SYSTEM)
            memory.put_bytes(trading.BALANCES, words(1, entry, 1))
        memory.write(scan.ENABLED, 1, case["enabled"])
        memory.write(base.FEE, 8, case["fee"])
        memory.put_bytes(base.CLOCK, struct.pack("<3I", *case["now"]))
        user = self.take(20)
        memory.put_bytes(user, SYSTEM)
        fixed, before = set(self.live) - self.own(), bytearray(memory.bytes_at(STATE, steps.STATE_SIZE))
        try:
            self.run(PASS, {x.RDI: STATE, x.RSI: user, x.RDX: 4, x.RCX: 6})
        except x.Panicked as stop:
            return ("panic:%s" % stop,) + ("-",) * 3
        except x.Halt as stop:  # a price of zero divides by zero in the least amount
            if not str(stop).startswith("division by zero"):
                raise
            return ("panic:zero price",) + ("-",) * 3
        after = bytearray(memory.bytes_at(STATE, steps.STATE_SIZE))
        for at, size in ((USERS, 0x20), (base.RESERVES, 0x20)):
            after[at - STATE:at - STATE + size] = before[at - STATE:at - STATE + size]
        if after != before:
            raise x.Halt("the state changed elsewhere")
        self.finish(fixed | self.own())
        reserves = {}
        for at, key in self.walk(base.RESERVES, scan.upsert.RESERVE_NODE)[0]:
            row = refresh.FIELDS.unpack(memory.bytes_at(at, refresh.FIELDS.size))
            reserves[int.from_bytes(key, "little")] = (row[1] if row[0] else None, *row[2:])
        if list(reserves) != sorted(case["reserves"]):
            raise x.Halt("the keys changed")
        users = self.accounts()[0]
        if set(users) - {SYSTEM}:
            raise x.Halt("another user appeared")
        kept = {token: row for token, row in reserves.items() if row != case["reserves"][token]}
        return (" ".join(self.done) or "-", " ".join(map(str, self.refusals)) or "-", shown_reserves(kept, case["reserves"]),
                "=" if users.get(SYSTEM) == held else shown_held(users.get(SYSTEM)))

    def own(self):
        return self.accounts()[1] | self.walk(base.RESERVES, scan.upsert.RESERVE_NODE)[1]


THEN, NOW = refresh.THEN, refresh.NOW
TOKENS = trading.DECIMALS
NAMES = ("ltv", "px", "cash", "paid", "pending", "low", "high", "borrowed", "borrow_cap", "borrow_user_cap", "borrow_index",
         "supplied", "cap", "user_cap", "index", "base", "top", "mid", "kink")
PLAIN = dict(zip(NAMES, (SCALE // 2, 100000, 10 ** 14, 0, 0, 0, 0, 3 * 10 ** 13, 1, 2, SCALE, 10 ** 14, 10 ** 17, 10 ** 16, SCALE,
                         0, SCALE, SCALE // 20, 8 * SCALE // 10)))


def pool(clock=NOW, **changes):
    if set(changes) - set(NAMES):
        raise KeyError(changes)
    return (*({**PLAIN, **changes}[name] for name in NAMES), *clock)


def alone_cases():
    def case(held, balances, reserves=None, enabled=1, tokens=TOKENS, now=NOW, fee=SCALE // 10, **changes):
        """By default one reserve, of token 2. Its least amount is 10 ** 9."""
        return dict(held=held, balances=balances, enabled=enabled, tokens=tokens, now=now, fee=fee,
                    reserves=reserves if reserves is not None else {2: pool(**changes)})

    least = 10 ** 9
    debt = {2: (77, 50 * least, 5, 0)}
    both = {2: (77, 50 * least, 88, 70 * least)}
    owned = {2: (0, 0, 88, 70 * least)}
    for enabled in (0, 1):
        for held in (None, {}, debt, both, owned):
            for balances in (None, {}, {2: (0, 0)}, {2: (60 * least, 0)}, {2: (60 * least, 55 * least)}, {1: (60 * least, 0)}):
                yield case(held, balances, enabled=enabled)
    # What is on hold is left alone.
    for total, hold in ((0, 5), (5 * least, 5 * least), (5 * least, 5 * least + 1), (5 * least, MAX), (MAX, 0), (5 * least, 4 * least)):
        for held in (debt, owned):
            yield case(held, {2: (total, hold)})
    # Around the whole debt, and around the point where the least amount would stay.
    for index in (SCALE, SCALE + 1, SCALE - 1, 3 * SCALE // 2 + 1, SCALE // 3, 7 * SCALE):
        owed = -(-50 * least * index // SCALE)
        for around in (owed, owed - least, owed * 99 // 100, owed * 9 // 10):
            for more in (-index // SCALE - 1, -2, -1, 0, 1, 2, index // SCALE + 1, least):
                yield case(debt, {2: (max(0, around + more), 0)}, borrow_index=index)
    for shares in (1, 2, 3, least - 1, least, least + 1, 2 * least):
        for at_hand in (1, 2, least // 2, least - 1, least, least + 1, 2 * least - 1, 2 * least, 2 * least + 1):
            for index in (SCALE, 3 * SCALE // 2 + 1):
                yield case({2: (1000, shares, 0, 0)}, {2: (at_hand, 0)}, borrow_index=index)
    # What is carried shrinks with the shares, or grows with the amount.
    for carried in (0, 1, 2, 10 ** 12 + 7, MAX):
        for at_hand in (1, 13 * least + 5, 49 * least, 50 * least, 60 * least):
            yield case({2: (carried, 50 * least, carried, 70 * least)}, {2: (at_hand, 0)}, borrow_index=SCALE + 7)
    # A supply needs the least amount afterwards and keeps to both caps.
    for index in (SCALE, SCALE + 1, 3 * SCALE // 2 + 1, SCALE // 3):
        for held in (0, 1, least // 2, least * SCALE // index, 70 * least):
            for at_hand in (1, 2, least // 2 - 1, least // 2, least // 2 + 1, least - 1, least, least + 1, least + 2):
                yield case({2: (0, 0, 9, held)} if held else {}, {2: (at_hand, 0)}, index=index)
        used = 10 ** 14 * index // SCALE
        for room in (-1, 0, 1, 2, 3, least, 5 * least - 1, 5 * least, 5 * least + 1, 6 * least):
            yield case(owned, {2: (5 * least, 0)}, index=index, cap=used + room)
            yield case({}, {2: (5 * least, 0)}, index=index, cap=used + room)
            yield case(owned, {2: (5 * least, 0)}, index=index, user_cap=70 * least * index // SCALE + room)
            yield case({}, {2: (5 * least, 0)}, index=index, user_cap=max(0, room))
    for px in (0, 1, 2, 99999, 10 ** 7, 10 ** 17, MAX):
        for held in (debt, owned, {}):
            yield case(held, {2: (5 * least, 0)}, px=px)
    # Indexes, totals and shares at their limits.
    for index in (0, 1, 1000, SCALE * 10 ** 5, MAX):
        for shares in (1, 60 * least, MAX // 2, MAX):
            for at_hand in (1, 10 ** 6, 10 ** 12, MAX):
                for px in (1, 10 ** 12):
                    yield case({2: (1, shares, 0, 0)}, {2: (at_hand, 0)}, borrow_index=index, borrowed=MAX, cash=MAX // 4, px=px)
                    yield case({2: (0, 0, 8, shares)}, {2: (at_hand, 0)}, index=index, supplied=MAX // 2, px=px, cap=MAX, user_cap=MAX)
    for change in ({"borrowed": 50 * least - 1}, {"borrowed": 50 * least}, {"borrowed": 495 * least // 10}, {"borrowed": 45 * least},
                   {"borrowed": 45 * least - 1}, {"borrowed": 0}, {"pending": 5 * least}, {"pending": MAX}, {"paid": 3, "pending": 4},
                   {"paid": MAX}, {"paid": MAX - 10 ** 14}, {"cash": MAX}, {"cash": MAX - 50 * least}, {"cash": 0}, {"cash": 6 * 10 ** 13},
                   {"supplied": 0, "borrowed": 0}, {"supplied": 2 * 10 ** 14}, {"supplied": MAX, "cap": MAX}, {"cash": 7 * 10 ** 13},
                   {"cash": 7 * 10 ** 13 - 1}, {"cash": 0, "borrowed": 10 ** 14}):
        for held in (debt, both, owned, {}):
            for at_hand in (30 * least, 50 * least, 80 * least):
                yield case(held, {2: (at_hand, 0)}, **change)
    # An attempt that is refused only because of rounding may succeed with less.
    for index in (SCALE + 1, 3 * SCALE // 2 + 1, 2 * SCALE - 1):
        for room in (0, 1, 2):
            for at_hand in (5 * least, 5 * least + 1, 5 * least + 2):
                total = 10 ** 14 + 12345
                yield case(owned, {2: (at_hand, 0)}, index=index, supplied=total, cap=total * index // SCALE + at_hand + room, cash=3 * 10 ** 14)
                yield case(owned, {2: (at_hand, 0)}, index=index, user_cap=70 * least * index // SCALE + at_hand + room, cash=3 * 10 ** 14)
    # Interest that is due changes the pool's funds only through fees.
    for then in (THEN, (base.day(2026, 1), 0, 0), (base.day(2025, 1), 0, 0), (base.day(2026, 352), 0, 0)):
        for fee in (0, SCALE // 10, SCALE, MAX):
            for pending in (0, 5):
                for held in (debt, owned):
                    yield case(held, {2: (80 * least, 0)}, clock=then, fee=fee, pending=pending, cash=2 * 10 ** 14)
    # The account needs a value before and after. Other positions decide that.
    for other in ({3: (0, 0, 0, MAX)}, {3: (0, MAX, 0, 0)}, {3: (0, 0, 0, 10 ** 16)}, {4: (0, 1, 0, 1)}):
        for index in (SCALE, 2 * SCALE):
            for held in (debt, owned):
                yield case({**held, **other}, {2: (80 * least, 0), 3: (5 * least, 0)},
                           {2: pool(), 3: pool(index=index, borrow_index=index, cap=MAX, user_cap=MAX)})
    edge = 0x28F5C28F5C28F5C * 100  # the first amount of token 0 that has no value at a price of one
    for short in (1, 10, 100, 101, 1000):
        for at_hand in (1, 99, 100, 101, 2000):
            for ltv in (None, SCALE):
                yield case({0: (0, 0, 3, edge - short)}, {0: (at_hand, 0)}, {0: pool(px=1, cap=MAX, user_cap=MAX, cash=MAX // 4, ltv=ltv)})
    for decimals in ((8, 7), (0, 19), (0, 20)):
        for at in (0, 1, 2):
            for held in (debt, {}, {1: (0, 0, 0, 5)}):
                yield case(held, {1: (5 * least, 0), 2: (60 * least, 0)}, {1: pool(), 2: pool()},
                           tokens=(*TOKENS[:at], decimals, *TOKENS[at + 1:]))
    for count in (2, 3):
        yield case(debt, {2: (60 * least, 0)}, tokens=TOKENS[:count])
        yield case(debt, {2: (60 * least, 0)}, tokens=TOKENS[:count], enabled=0)
    # All reserves in order, each for itself. Two levels of map nodes in the last ones.
    everything = {token: pool() for token in range(6)}
    yield case({token: (1, (token % 2) * 50 * least, 2, 30 * least) for token in range(6)}, {token: (60 * least, token) for token in range(6)},
               everything)
    yield case(None, {token: (10 ** 13, 0) for token in range(6)}, everything)
    yield case({0: (0, 5, 0, 0), 9: (0, 1, 0, 0)}, {0: (10 ** 13, 0)}, everything)  # a position without a reserve
    yield case(debt, {2: (60 * least, 0)}, {})
    for count in (12, 30):
        yield case({token: (1, 10 ** 11 * (token % 3), 2, 10 ** 12) for token in range(count)},
                   {token: (10 ** 10 * token, 0) for token in range(count)}, {token: pool() for token in range(count)}, tokens=((2, 8),) * count)
    rng = random.Random(237)
    for _ in range(500):
        rows, held, balances = {}, {}, {}
        for token in rng.sample(range(6), rng.choice((1, 1, 2, 3))):
            index, borrow_index = (SCALE + rng.choice((0, rng.randrange(SCALE))) for _ in range(2))
            supplied = rng.randrange(1, 10 ** rng.randrange(9, 16))
            borrowed = rng.randrange(supplied * index // borrow_index + 1)
            equal = -(-supplied * index // SCALE) - borrowed * borrow_index // SCALE
            owes, owns = (rng.choice((0, rng.randrange(10 ** rng.randrange(1, 16)))) for _ in range(2))
            rows[token] = pool(
                borrowed=borrowed, supplied=supplied, index=index, borrow_index=borrow_index, px=rng.randrange(1, 10 ** 7),
                cash=max(0, equal + rng.choice((0, 0, rng.randrange(10 ** 9)))), paid=rng.randrange(10 ** 9),
                ltv=rng.choice((None, rng.randrange(SCALE + 1))), cap=rng.choice((MAX, 10 ** 17, rng.randrange(10 ** 16))),
                user_cap=rng.choice((MAX, 10 ** 16, rng.randrange(10 ** 14))))
            if rng.random() < 0.8:
                held[token] = rng.randrange(10 ** 9), min(owes, borrowed), rng.randrange(10 ** 9), min(owns, supplied)
            total = rng.choice((rng.randrange(10 ** rng.randrange(1, 16)), min(owes, borrowed) * borrow_index // SCALE + rng.randrange(3)))
            balances[token] = total, rng.choice((0, 0, rng.randrange(total + 1)))
        yield case(held, balances, rows, fee=rng.randrange(SCALE))


STEP_CASES = step.cases


def joined_cases():
    """The cases of the whole step, without those that stand in for the pass."""
    return [case for case in STEP_CASES() if case["debt"] is None]


def shown_reserves(rows, defaults=None):
    """Only the fields that differ from the plain reserve, or from `defaults`."""
    def shown(key, row):
        plain = pool() if defaults is None else defaults[key]
        return "/".join("" if value == default else "-" if value is None else str(value) for value, default in zip(row, plain))

    return " ".join("%d:%s" % (key, shown(key, row)) for key, row in sorted(rows.items())) or "-"


def shown_held(held):
    return "none" if held is None else " ".join("%d:%s" % (key, refresh.joined(row)) for key, row in sorted(held.items())) or "-"


def alone_rows(rig, layouts=range(4), part=slice(None)):
    for case in list(alone_cases())[part]:
        result = base.agree(rig.alone(case, layout) for layout in layouts)
        balances = case["balances"]
        yield "\t".join((str(case["enabled"]), " ".join(map(refresh.joined, case["tokens"])), shown_held(case["held"]),
                         "none" if balances is None else shown_held(balances), shown_reserves(case["reserves"]),
                         refresh.joined(case["now"]), str(case["fee"]), *result))


def joined_rows(rig, layouts=range(4), part=slice(None)):
    step.cases = lambda: joined_cases()[part]
    return step.rows(rig, layouts)


TABLES = {ALONE: ("enabled\ttokens\theld\tbalances\treserves\tnow\tfee\tcalls\trefused\treserves_after\theld_after", alone_rows),
          JOINED: (step.HEADER, joined_rows)}
CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x2A884D8 + 2, 0x02, 0x01),  # it repays first
    (0x2A8858C + 1, 0x84, 0x85),  # it supplies only without a debt
    (0x2A885B0 + 2, 0x01, 0x02),  # and that is a supply
    (0x2C3820A + 3, 0x04, 0x03),  # which kind of pass
    (0x22B27BD + 3, 0x02, 0x01),  # which reserves
    (0x276203D, 0x75, 0x74),  # the switch
    (0x276203F + 3, 0x0A, 0x0B),  # status when it is off
    (0x2BB4967 + 8, 0xEF, 0xEE),  # 0.99 of the largest amount
    (0x2BB4985 + 8, 0xEC, 0xEB),  # 0.9 of it
    (0x2BB4E02 + 3, 0xFE, 0xFF),  # a refusal is tried again
    (0x2BB4E13 + 3, 0x03, 0x02),  # three attempts
    (0x2BB4EDE + 1, 0x85, 0x84),  # the pool's funds rise by the amount
    (0x2BB9D18 + 4, 0x00, 0x01),  # how the word carried with the shares changes
    (0x2BB9FF3 + 1, 0x0D, 0x0C),  # the least amount
    (0x2BBA02D + 2, 0x11, 0x10),  # the pool's equity
    (0x2BBA366 + 1, 0x00, 0x01),  # the least amount itself
    (0x2BBA36E + 1, 0x01, 0x00),  # it is rounded up
    (0x2BBA38B + 2, 0x05, 0x04),  # which index belongs to which side
    (0x2BBA4B5 + 3, 0x40, 0x20),  # the caps of the supply side
    (0x2BBA4CD + 4, 0x10, 0x08),  # the cap of a user
    (0x2BBA61E + 2, 0x42, 0x43),  # no room above a cap
    (0x2BBA70D + 2, 0x42, 0x47),  # the room under the reserve's cap
    (0x2BBA716 + 1, 0x84, 0x85),  # the user's cap counts
    (0x2BBAC1E + 2, 0x42, 0x47),  # the room under it
    (0x2BBA792 + 2, 0x47, 0x43),  # exactly the least amount may be supplied
    (0x2BBA5AF + 2, 0xC0, 0xC9),  # a debt that is covered
    (0x2BBAA1E + 1, 0x86, 0x82),  # exactly the least amount may stay owed
    (0x2BBF9F8, 0x74, 0x75),  # the shares are rounded down
    (0x2BBFA66 + 1, 0x86, 0x82),  # a debt that is repaid exactly
    (0x2BBFBA9, 0x74, 0x75),  # what is owed is rounded up
    (0x2BBFC45 + 1, 0x84, 0x85),  # the cash rises
    (0x269B3BB + 1, 0x29, 0x01),  # what is on hold does not count
    (0x2A8BDC7 + 1, 0x11, 0x10),  # the status of the write-back
    (0x2A8BDD6 + 3, 0xF1, 0xF2),  # the error for a refusal
    (0x2A8BDDB + 3, 0x0C, 0x0D),
    (0x2A8937E + 2, 0xF1, 0xC9),  # no change without a value before it
)


def control(image, address, original, replacement, tables):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
    changed, stopped = None, None  # the first row that changes is enough, in one layout
    try:
        found = zip(tables[ALONE], alone_rows(Rig(image, {address: replacement}), (0,)))
        changed = next((at for at, (want, got) in enumerate(found) if want != got), None)
    except (x.Halt, x.EvidenceError, x.Panicked, ValueError, KeyError, IndexError, StopIteration, struct.error) as error:
        stopped = str(error).split(":")[0] or type(error).__name__
    if changed is None and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "first_row_changed": changed, "stopped": stopped}


PARTS = 48


def table_part(job):
    """Every PARTS-th row of a table, and the instructions that were interpreted for them."""
    path, at = job
    rig = Rig(IMAGE)
    return list(TABLES[path][1](rig, part=slice(at, None, PARTS))), rig.seen


def control_part(row):
    return control(IMAGE, *row, STORED)


def interpret(image):
    """The tables, the controls and the instructions seen. The work is shared by processes."""
    global IMAGE, STORED
    IMAGE = image
    Rig(image)  # finds the functions under the pass, once for all processes
    fork, workers = multiprocessing.get_context("fork"), min(12, os.cpu_count() or 1)
    jobs = [(path, at) for path in TABLES for at in range(PARTS)]
    with fork.Pool(workers) as pool:
        parts = dict(zip(jobs, pool.map(table_part, jobs, 1)))
    tables, seen = {}, set()
    for path in TABLES:
        tables[path] = [None] * sum(len(parts[path, at][0]) for at in range(PARTS))
        for at in range(PARTS):
            rows, visited = parts[path, at]
            tables[path][at::PARTS] = rows
            seen |= set(visited)
    STORED = tables
    with fork.Pool(workers) as pool:
        return tables, pool.map(control_part, CONTROLS, 1), seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    relative = image.relative()
    if any(relative.get(slot) != target for slot, target in SLOTS.items()):
        raise x.EvidenceError("slot binding moved")
    tables, controls, seen = interpret(image)
    files = {path: header + "\n" + "\n".join(tables[path]) + "\n" for path, (header, _) in TABLES.items()}
    bodies = {}
    for start in BODIES:
        start, end = image.exact_fde(start)
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in seen]}
    result = json.dumps({"target_sha256": x.SHA256, "bodies": bodies, "controls": controls, "rows": {
        str(path.relative_to(ROOT)): {"count": len(tables[path]), "sha256": hashlib.sha256(table.encode()).hexdigest()}
        for path, table in files.items()}}, indent=1, sort_keys=True) + "\n"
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
