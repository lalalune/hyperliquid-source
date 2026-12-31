#!/usr/bin/env python3
"""RE-010: interpret the whole periodic borrow-lend step of node #115.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x2be79b4..0x2be7fc5 of 0x2bdf8f0, with the blocks that
it jumps to and the functions below it.

    python3 research/work-items/RE-010-node115-borrow-lend-step/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-borrow-lend-step/verify.py --write   # regenerate the rows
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


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), PACKET.parent / ("RE-010-node115-%s/verify.py" % name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


steps, refresh = load("liquidation-step"), load("oracle-refresh")
trades, planner, scan, base, trading, text, words = (
    steps.trades, steps.planner, steps.scan, steps.base, steps.trading, steps.text, steps.words)
MAX, STATE, SYSTEM, SCALE, E8, USERS = steps.MAX, steps.STATE, steps.SYSTEM, steps.SCALE, steps.E8, steps.USERS

ROWS = ROOT / "src/exchange/tests/data/borrow_lend_step.tsv"
RESULT = PACKET / "verification.json"
HEADER = ("clock\tsettings\tprices\treserves\tusers\tchecked\tcaps\tbalances\tdebt_after_trading\tresult\tcalls\treserves_after\tusers_after\t"
          "balances_after\trefused\tcounts")
START, NOT_DUE, END = 0x2BE79B4, 0x2BE832F, 0x2BE7FC5
BEFORE, AFTER, PASS = 0x2A8A360, 0x2A8A000, 0x2C37EE0  # the last is a hook
PIECES = ((START, 0x2BE7D3F), (0x2BE7D3F, END))
LIMIT, SHORT = scan.LIMIT, scan.SHORT
CHANGED = ((USERS, 0x20), (base.RESERVES, 0x20), (trades.NEXT_ORDER, 8), (scan.ENABLED, 1), (SHORT, 1), (steps.TOTALS, 0xC8),
           (steps.REFUSED, 0x18), (refresh.LAST, 8))


class Rig(steps.Rig):
    whole_under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        grow = {refresh.GROW_PRICES: lambda m: refresh.Rig.double(self, m, 8, 4),
                refresh.GROW_TEXTS: lambda m: refresh.Rig.double(self, m, 16, 4)}
        self.slots.update(grow)
        self.calls.update({refresh.KEEP: lambda m: refresh.Rig.keep(self, m), PASS: self.after_trading, scan.NOW: self.clock})
        if Rig.whole_under is None:
            Rig.whole_under = text.closure(image, (refresh.REFRESH, BEFORE, AFTER, trading.TRADE, base.WITHDRAW),
                                           {*self.slots, *self.calls, text.UNWIND})
        self.real = (self.real | Rig.whole_under) - set(self.calls) - set(grow)

    def clock(self, m):
        m.regs[x.RAX], m.regs[x.RDX], m.keep_rdx = 0x1111, 0x2222, True

    def credit(self, m):
        if (m.regs[x.RDI], m.regs[x.RCX] & 0xFF) != (STATE + 0x80, 0) or self.user(m.regs[x.RSI]) != SYSTEM:
            raise x.Halt("unexpected spot credit")
        token, amount = m.regs[x.RDX], m.regs[x.R8]
        self.done.append("credit:%d:%d" % (token, amount))
        self.move(token, amount)

    def move(self, token, amount):
        at = self.balance_at[token]
        self.memory.write(at, 8, max(0, min(MAX, self.memory.read(at, 8) + amount)))

    def trade(self, m):
        """The order fills at once; what it costs is left out."""
        token, sell, amount = m.regs[x.RSI], m.regs[x.RDX] & 0xFF, m.regs[x.RCX]
        if m.regs[x.RDI] != STATE:
            raise x.Halt("unexpected order")
        self.done.append("%s:%d:%d:%x" % (("buy", "sell")[sell], token, amount, self.xmm[0] & MAX))
        self.move(token, -amount if sell else amount)

    def after_trading(self, m):
        if (m.regs[x.RDI], m.regs[x.RDX] & 0xFF, m.regs[x.RCX]) != (STATE, 4, 6) or self.user(m.regs[x.RSI]) != SYSTEM:
            raise x.Halt("unexpected pass over the reserves")
        self.done.append("pass")
        if self.case["debt"] is not None:
            at = next(at for at, key in self.walk(USERS, base.USER_NODE, 20)[0] if key == SYSTEM)
            at = next(at for at, key in self.walk(at, trading.POSITION_NODE)[0] if key == bytes(8))
            m.memory.write(at + 8, 8, self.case["debt"])

    def whole(self, case, layout):
        self.case, memory = case, self.memory
        self.done, self.waiting, self.counted, self.found, self.credits = [], False, {}, [], []
        self.prepare([row[:2] for row in case["tokens"]], case["users"], {}, layout)
        memory.statics[steps.ONCE] = 0
        self.place_meta(case["tokens"], case["pairs"])
        self.place(base.PRICES, [words(*row) for row in sorted(case["prices"].items())], 8, base.PRICE_NODE, layout % 2)
        rows = [words(key) + refresh.FIELDS.pack(row[0] is not None, row[0] or 0, *row[1:]) + bytes(4)
                for key, row in sorted(case["reserves"].items())]
        self.place(base.RESERVES, rows, 0xB0, scan.upsert.RESERVE_NODE, layout // 2)
        rows = [words(key, total, 0x5555, 0x6666) for key, total in sorted(case["balances"].items())]
        self.place(base.OWN, rows, 0x18, trading.BALANCE_NODE, layout % 2)
        self.balance_at = {int.from_bytes(key, "little"): at for at, key in self.walk(base.OWN, trading.BALANCE_NODE)[0]}
        entry = self.take(0x70)
        memory.put_bytes(entry, memory.bytes_at(base.OWN, 0x20) + bytes(0x38) + SYSTEM)
        memory.put_bytes(trading.BALANCES, words(1, entry, 1))
        entries = self.take(0x30 * len(case["caps"]) + 1)
        for at, (key, cap) in enumerate(case["caps"].items()):
            memory.put_bytes(entries + 0x30 * at, words(1, cap, 0x7777, 0x7777, 0x1234, key))
        memory.put_bytes(planner.CAPS, words(8, entries, len(case["caps"])))
        now, interval, last = case["clock"]
        trades.TIME = struct.pack("<3I", *now)
        dex, time = self.take(0x510), self.take(16)
        memory.put_bytes(dex, bytes(0x510))
        memory.put_bytes(STATE + 0x7C8, words(dex, 1))
        memory.put_bytes(time, struct.pack("<3I", *now))
        memory.put_bytes(base.CLOCK, struct.pack("<3I", *now))
        for at, size, value in ((scan.ENABLED, 1, case["enabled"]), (SHORT, 1, case["short"]), (LIMIT, 8, case["limit"]), (steps.EXEMPT, 1, 0),
                                (trades.NEXT_ORDER, 8, steps.ORDER), (base.FEE, 8, case["fee"]), (refresh.INTERVAL, 8, interval),
                                (refresh.LAST, 8, last), (STATE + 0xB9A, 1, refresh.MAINNET), (refresh.NATIVE, 8, x.to_bits(1.0)),
                                (refresh.NATIVE + 8, 8, x.to_bits(1.0)), (refresh.SPOT, 8, 0)):
            memory.write(at, size, value)
        memory.put_bytes(steps.SEEDS, words(0x5EED1, 0x5EED2))
        memory.put_bytes(steps.TOTALS, words(*(0,) * 25))
        case["counted"] = 0
        memory.put_bytes(steps.REFUSED, words(0, 0, 0))
        self.modes, self.asked = {}, dict.fromkeys(case["users"], 0)
        for user in case["users"]:
            self.modes[user] = at = self.take(0x40)
            memory.write(at + 0x3C, 1, case["checked"].get(user, (1,))[0])
        self.counters = self.take(0xD0 * len(case["users"]) + 1)
        self.regs = [x.POISON] * 16
        self.regs[x.RSP] = frame = x.STACK_TOP - 0x1000 & ~15
        self.regs[x.RBX] = time
        for at, value in ((0x18, STATE), (0x20, planner.SPOT), (0x118, time)):
            memory.write(frame + at, 8, value)
        memory.put_bytes(frame + 0x1C0, struct.pack("<3I", *now))
        self.place_refused()
        fixed, before = set(self.live) - self.changing(), bytearray(memory.bytes_at(STATE, steps.STATE_SIZE))
        pc, limit = START, self.step_limit
        try:
            while pc not in (NOT_DUE, END):
                limit -= 1
                if limit < 0:
                    raise x.Halt("step limit")
                row = self.cache.get(pc)
                if row is None:
                    row = self.cache[pc] = x.decode(self.read_code, pc)
                self.seen.add(pc)
                pc = self.step(row)
        except x.Panicked as stop:
            return ("panic:%s" % stop,) + ("-",) * 6
        if self.regs[x.RSP] != frame or self.waiting:
            raise x.Halt("unbalanced stack or trades without events")
        after = bytearray(memory.bytes_at(STATE, steps.STATE_SIZE))
        if pc == NOT_DUE and after != before:
            raise x.Halt("a step that is not due changed the state")
        for at, size in CHANGED:
            after[at - STATE:at - STATE + size] = before[at - STATE:at - STATE + size]
        if after != before:
            raise x.Halt("the state changed elsewhere")
        self.place_refused()
        self.finish(fixed | self.changing())
        reserves = {}
        for at, key in self.walk(base.RESERVES, scan.upsert.RESERVE_NODE)[0]:
            row = refresh.FIELDS.unpack(memory.bytes_at(at, refresh.FIELDS.size))
            reserves[int.from_bytes(key, "little")] = (row[1] if row[0] else None, *row[2:])
        if list(reserves) != sorted(case["reserves"]):
            raise x.Halt("the keys changed")
        refused = self.walk(steps.REFUSED_MAP, steps.SET_NODE, 20)[0]
        result = "%d:%d:%d:%d:%d" % (pc == END, *(memory.read(at, size) for at, size in (
            (refresh.LAST, 8), (scan.ENABLED, 1), (SHORT, 1), (trades.NEXT_ORDER, 8))))
        balances = {token: memory.read(at, 8) for token, at in self.balance_at.items()}
        return (result, " ".join(self.done) or "-", shown_reserves({k: row for k, row in reserves.items() if row != case["reserves"][k]}),
                steps.shown_users(self.accounts()[0]), trades.joined(sorted(balances.items())),
                " ".join(scan.short(key) for _, key in refused) or "-", self.count_row(steps.TOTALS))

    def changing(self):
        """The allocations of the maps that the step may change."""
        return (self.accounts()[1] | self.walk(steps.REFUSED_MAP, steps.SET_NODE, 20)[1]
                | self.walk(base.RESERVES, scan.upsert.RESERVE_NODE)[1])


A, B, C = steps.A, steps.B, steps.C
PX = steps.PX
THEN, NOW = refresh.THEN, refresh.NOW


def cases():
    def case(users, prices=None, clock=(NOW, 3000, 0), enabled=1, short=0, limit=1000 * E8, checked=None, caps=None, balances=None, debt=None,
             fee=SCALE // 10, tokens=steps.FLAT, pairs=steps.PAIRS, then=NOW, gone=(), **special):
        rows = {0: (None, 100), 1: (SCALE // 2, PX), 2: (4 * SCALE // 5, PX), 3: (SCALE // 4, PX), 4: (None, PX), 5: (SCALE, PX)}
        rows.update({int(name[1:]): row for name, row in special.items()})
        reserves = {}
        for token, (ltv, px, *cash) in rows.items():
            row = list(refresh.reserve(px, ltv=ltv, clock=then))
            row[2] = cash[0] if cash else row[2]
            reserves[token] = tuple(row)
        return dict(users=users, prices={token: PX for token in range(1, 6)} if prices is None else prices, clock=clock, enabled=enabled,
                    short=short, limit=limit, checked=checked or {}, caps=caps or {}, balances={**dict.fromkeys(range(6), 0), **(balances or {})},
                    debt=debt, fee=fee, tokens=tokens, pairs=pairs,
                    reserves={token: row for token, row in reserves.items() if token not in gone})

    def owes(debt, supply=130 * E8, token=1):
        return {0: (debt * 7 // 8, debt, 0, 0), token: (0, 0, supply * 9 // 11, supply)}

    part, full, fine = owes(100 * E8), owes(128 * E8), owes(50 * E8)
    own = {0: (1, 40 * E8, 0, 0), 1: (0, 0, 3, 20 * E8), 2: (0, 0, 4, 30 * E8), 3: (5, 6 * E8, 0, 0), 5: (7, 2 * E8, 0, 9 * E8)}
    # Once in each interval, and nothing otherwise.
    ms = 1000 * (((2026 - 1970) * 365 + 14 + 350) * 86400 + NOW[1]) + NOW[2] // 10 ** 6
    current = ms // 3000
    for last in (0, current - 1, current, current + 1, MAX):
        for users in ({}, {A: part, SYSTEM: own}):
            yield case(users, clock=(NOW, 3000, last))
    for interval in (1, 999, 1000, 2500, 9, 13, 60000, MAX):  # the orders get it in seconds
        yield case({SYSTEM: own}, clock=(NOW, interval, 0))
    # Whether borrow-lend is on, and whether the liquidator has a value before and after its trading.
    for enabled in (0, 1):
        for short in (0, 1):
            for users in ({}, {A: part}, {A: part, B: full, C: fine}, {A: part, SYSTEM: {}}, {A: full, SYSTEM: own}, {SYSTEM: own}):
                for limit in (0, 10 * E8, 1000 * E8):
                    yield case(users, enabled=enabled, short=short, limit=limit)
            for gone in ((1,), (3,), (0,)):
                yield case({A: part, SYSTEM: own}, enabled=enabled, short=short, gone=gone)
                yield case({A: owes(100 * E8, token=2), SYSTEM: {3: (1, E8, 0, 0), 2: (0, 0, 1, E8)}}, enabled=enabled, short=short, gone=gone)
                yield case({A: part, B: full, SYSTEM: {4: (1, 2, 3, 4)}}, enabled=enabled, short=short, gone=gone)  # only A and B lack one
            for debt in (0, 5 * E8, 10 ** 12, 10 ** 17, 10 ** 18, MAX):
                yield case({A: part, SYSTEM: own}, enabled=enabled, short=short, debt=debt)
                yield case({A: part, SYSTEM: own}, enabled=enabled, short=short, debt=debt, limit=50 * E8)
    # A status within the trading: an amount too large to value, or a withdrawal that is refused.
    yield case({A: part, SYSTEM: {0: (0, E8, 0, 0), 4: (0, 10 ** 17 * 5, 0, 0)}}, {4: 1000 * PX})
    yield case({A: part, SYSTEM: {0: (0, 10 ** 17, 0, 0), 4: (0, 10 ** 17, 0, 0)}}, {4: 100 * PX})
    for index in (2, 1):
        row = {"t2": (4 * SCALE // 5, PX, 10 * E8)}
        yield case({A: part, SYSTEM: {0: (0, 50 * E8, 0, 0), 2: (0, 0, 4, 30 * E8), index: (0, 0, 4, 30 * E8)}}, **row)
    # What the liquidator has at hand, and what it lacks.
    for at_hand in (0, 10 * E8, 39 * E8, 40 * E8, 46 * E8, 48 * E8, 49 * E8, 500 * E8):
        yield case({A: part, SYSTEM: own}, balances={0: at_hand})
        yield case({A: part, SYSTEM: own}, balances={0: at_hand, 3: 6 * E8, 5: E8})
    # Balances after the trading decide what the caps still let it take over.
    for cap in (E8, 25 * E8, 60 * E8, 140 * E8, 200 * E8):
        for balance in (0, 5 * E8, 100 * E8):
            yield case({A: part, B: full, SYSTEM: own}, caps={1: cap}, balances={1: balance})
            yield case({A: part, B: full, SYSTEM: {0: (1, E8, 0, 0)}}, caps={1: cap}, balances={1: balance})
            yield case({A: part, B: full, SYSTEM: {0: (1, 40 * E8, 0, 0), 1: (1, 20 * E8, 0, 0)}}, caps={1: cap}, balances={1: balance})
    # The new prices decide who is liquidated. Without one the old price stays.
    for percent in (50, 75, 77, 90, 97, 98, 100, 110, 130, 135):
        for named in ({}, {"t1": (SCALE // 2, PX // 2)}):
            yield case({A: part, B: full, C: fine, SYSTEM: own}, {1: PX * percent // 100, 2: PX, 3: PX, 5: PX}, **named)
            yield case({A: part, C: fine, SYSTEM: own}, {2: PX * percent // 100, 3: PX * percent // 100}, **named)
    # Interest since the last step comes first.
    for then in (THEN, (base.day(2026, 1), 0, 0), (base.day(2025, 360), 0, 0)):
        for fee in (0, SCALE // 10):
            for users in ({A: owes(97 * E8 + 4 * 10 ** 7), B: full, SYSTEM: own}, {A: owes(97 * E8 + 4 * 10 ** 7)}, {SYSTEM: own}):
                yield case(users, then=then, fee=fee)
    # Accounts that are checked first.
    for answers in ((0, 0), (1, 0), (1, 1)):
        for left in (None, 50 * E8):
            yield case({A: part, B: full, SYSTEM: own}, checked={A: (4, answers, left)})
    # Where the target panics: inconsistent metadata, or a word beyond the signed ones.
    yield case({A: part, SYSTEM: own}, limit=1 << 63)
    yield case({}, limit=1 << 63, enabled=0)
    for decimals in ((8, 7), (0, 20)):
        for token in (1, 2, 4):
            changed = tuple((*decimals, row[2]) if at == token else row for at, row in enumerate(steps.FLAT))
            yield case({A: part, SYSTEM: own}, tokens=changed)
            yield case({A: part, SYSTEM: own}, tokens=changed, clock=(NOW, 3000, MAX))
    rng = random.Random(2883)
    for _ in range(250):
        special = {"t%d" % token: (rng.choice((None, rng.randrange(SCALE // 3, SCALE + 1))), PX * rng.randrange(50, 200) // 100,
                                   rng.randrange(700 * E8)) for token in range(1, 6)}
        prices = {token: PX * rng.randrange(50, 200) // 100 for token in range(1, 6) if rng.random() < 0.8}
        users, checked = {}, {}
        for user in rng.sample((A, B, C), rng.randrange(0, 4)):
            supplies = {token: rng.randrange(1, 200 * E8) for token in rng.sample(range(1, 6), rng.randrange(1, 4))}
            most = sum(amount * prices.get(token, special["t%d" % token][1]) // PX * (special["t%d" % token][0] or 0) // SCALE
                       for token, amount in supplies.items())
            users[user] = {0: (1, most * rng.randrange(90, 150) // 100, 0, 0), **{token: (0, 0, at // 2, at) for token, at in supplies.items()}}
            if rng.random() < 0.3:
                checked[user] = 4, (rng.randrange(3), rng.randrange(3)), None
        if rng.random() < 0.85:
            held = {0: (1, rng.randrange(60 * E8), 0, 0)}
            for token in rng.sample(range(1, 6), rng.randrange(0, 5)):
                held[token] = (3, rng.choice((0, rng.randrange(20 * E8))), 4, rng.choice((0, rng.randrange(40 * E8))))
            users[SYSTEM] = held
        yield case(users, prices, checked=checked, short=rng.randrange(2), limit=rng.randrange(80 * E8), then=rng.choice((NOW, THEN)),
                   enabled=rng.random() < 0.9, caps={token: rng.randrange(100 * E8) for token in rng.sample(range(6), rng.randrange(3))},
                   balances={token: rng.randrange(60 * E8) for token in rng.sample(range(6), rng.randrange(6))},
                   debt=rng.choice((None, None, rng.randrange(100 * E8))) if SYSTEM in users else None, **special)


def shown_reserves(reserves):
    """LTV, price, cash and the two bounds for a reserve that is otherwise as `refresh.reserve` makes it."""
    def shown(row):
        ltv, px, cash, _, _, low, high = row[:7]
        plain = refresh.reserve(px, low, high, ltv)
        return refresh.joined((ltv, px, cash, low, high) if row == (*plain[:2], cash, *plain[3:]) else row)

    return " ".join("%d:%s" % (key, shown(row)) for key, row in sorted(reserves.items())) or "-"


def rows(rig, layouts=range(4)):
    for case in cases():
        result = base.agree(rig.whole(case, layout) for layout in layouts)
        checked = " ".join("%s=%d:%d:%d:%s" % (scan.short(user), mode, *(answer > 0 for answer in answers), steps.change_of(user, change))
                           for user, (mode, answers, change) in sorted(case["checked"].items())) or "-"
        spots = ",".join("%d/%d/%s" % (size, wei, "+".join(map(str, listed))) for size, wei, listed in case["tokens"])
        now, interval, last = case["clock"]
        yield "\t".join((
            "%s:%d:%d" % (refresh.joined(now), interval, last),
            "%d:%d:%d:%d:%s" % (case["enabled"], case["short"], case["limit"], case["fee"], spots), trades.joined(sorted(case["prices"].items())),
            shown_reserves(case["reserves"]), steps.shown_users(case["users"]), checked, trades.joined(sorted(case["caps"].items())),
            trades.joined(sorted(case["balances"].items())), "-" if case["debt"] is None else str(case["debt"]), *result))


CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x2BE7B2B + 3, 0x70, 0x78),  # the reserves that are refreshed
    (0x2BE7B32 + 3, 0x18, 0x10),  # the spot prices
    (0x2BE7BDE + 1, 0x84, 0x85),  # no trading without a value
    (0x2BE7C3E + 5, 0x18, 0x20),  # the interval in the orders
    (0x2BE7C86 + 1, 0x11, 0x10),  # a status within the trading
    (0x2BE7C8F + 6, 0x00, 0x01),  # switches borrow-lend off
    (0x2BE7D1D + 1, 0x11, 0x10),  # a status before or after it
    (0x2BE7D44 + 6, 0x00, 0x01),  # no liquidations when it is off
    (0x2BE7D4B, 0x74, 0x75),
    (0x2BE7E23 + 6, 0x00, 0x01),  # and no mark without a value
    (0x2A8A48D, 0x74, 0x75),  # the value before
    (0x2A8A05D, 0x74, 0x75),  # the value after
    (0x2A8A130 + 1, 0x84, 0x85),  # a loss only counts for other accounts
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    rig = Rig(image)
    lines = list(rows(rig))
    table = HEADER + "\n" + "\n".join(lines) + "\n"
    controls = []
    for address, original, replacement in CONTROLS:
        if image.blob[image.offset(address)] != original:
            raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
        changed, stopped = None, None  # the first row that changes is enough, in one layout
        try:
            found = zip(lines, rows(Rig(image, {address: replacement}), (0,)))
            changed = next((at for at, (want, got) in enumerate(found) if want != got), None)
        except (x.Halt, x.EvidenceError, x.Panicked, ValueError, KeyError, IndexError, StopIteration, struct.error) as error:
            stopped = str(error).split(":")[0] or type(error).__name__
        if changed is None and not stopped:
            raise x.EvidenceError("control %#x has no effect" % address)
        controls.append({"va": hex(address), "from": original, "to": replacement, "first_row_changed": changed, "stopped": stopped})
    bodies = {}
    for start, end in (*PIECES, image.exact_fde(BEFORE), image.exact_fde(AFTER)):
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in rig.seen]}
    result = json.dumps({"target_sha256": x.SHA256, "bodies": bodies, "controls": controls, "rows": {str(ROWS.relative_to(ROOT)): {
        "count": len(lines), "sha256": hashlib.sha256(table.encode()).hexdigest()}}}, indent=1, sort_keys=True) + "\n"
    if write:
        ROWS.write_text(table)
        RESULT.write_text(result)
    elif RESULT.read_text() != result or ROWS.read_text() != table:
        raise x.EvidenceError("stored rows or result differ")
    print("%s: %d rows" % (ROWS.relative_to(ROOT), len(lines)))
    for start, body in bodies.items():
        print("%s: %d/%d instructions interpreted" % (start, body["instructions"] - len(body["not_executed"]), body["instructions"]))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
