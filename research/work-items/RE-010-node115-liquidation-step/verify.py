#!/usr/bin/env python3
"""RE-010: interpret the step in which node #115 liquidates borrow-lend accounts.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x2be7d3f..0x2be7db7 of 0x2bdf8f0, whose loops are at
0x2be7ece, 0x2be880a..0x2be9b39 and 0x2be9c4b..0x2be9cd5, with the functions below it.

    python3 research/work-items/RE-010-node115-liquidation-step/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-liquidation-step/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import importlib.util
import itertools
import json
import random
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "liquidation_trades_115", PACKET.parent / "RE-010-node115-liquidation-trades/verify.py")
trades = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trades)
planner, scan, base, trading, text, words = trades.planner, trades.scan, trades.base, trades.trading, trades.text, trades.words
transfer = planner.transfer
MAX, STATE, SYSTEM, SCALE, E8, NICHE = scan.MAX, scan.STATE, scan.SYSTEM, scan.SCALE, scan.E8, scan.NICHE
USERS = scan.USERS

ROWS = ROOT / "src/exchange/tests/data/liquidation_step.tsv"
RESULT = PACKET / "verification.json"
HEADER = "reserves\tusers\tchecked\tcaps\tbalances\trefused\tresult\tcalls\tusers_after\trefused_after\tcounts\tby_user"
START, ENDS, RECHECK = 0x2BE7D3F, (0x2BE7DB7, 0x2BE7DBF), 0x2C38BC0
PIECES = ((0x2BE7D3F, 0x2BE7DB7), (0x2BE7ECE, 0x2BE7F6A), (0x2BE880A, 0x2BE8843), (0x2BE8863, 0x2BE9B3E), (0x2BE9B98, 0x2BE9BD4),
          (0x2BE9C4B, 0x2BE9CDA))
# Hooks: the account's mode, the cross margin of its perps, the removal of its orders, the two handlers of trades, and the
# counters of one account.
MODE, PERPS, CANCEL, SETTLE, EVENTS = 0x2A8A770, 0x2A84E60, 0x2BF9910, 0x22F09C0, 0x241A3C0
HASH, ENTRY, COUNTS = 0x2B6E540, 0x26F7EB0, 0x26F6FF0
BELOW = (RECHECK, 0x2390430, 0x26DC590, 0x2824860, 0x2310290, 0x247A370, 0x2474870, 0x23023A0, 0x5963110, scan.VALUES, scan.SCAN,
         planner.PLANNER, transfer.TRANSFER, scan.MARGIN, base.VALUES, 0x369A210)
EXEMPT, TOTALS, REFUSED, BY_USER, SEEDS = STATE + 0x7B8, STATE + 0xA78, STATE + 0xB78, STATE + 0x9B0, STATE + 0x9E8
SET_NODE = (0, 8, 0xE8, 0, 0xE4, 0xE8)
ONCE = 0x64F01D8  # a counter that is registered once, outside the state
COUNT_FIELDS = (0x40, 0x48, *range(0x50, 0xA0, 8))
TIME = trades.TIME
ORDER = 70


class Rig(trades.Rig):
    step_under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.calls.update({MODE: self.mode, PERPS: self.perps, CANCEL: self.cancel, SETTLE: self.settle, EVENTS: self.events,
                           HASH: self.hash_user, ENTRY: self.entry, COUNTS: self.counts})
        if Rig.step_under is None:
            Rig.step_under = text.closure(image, BELOW, {*self.slots, *self.calls, text.UNWIND})
        self.real = (self.real | Rig.step_under) - set(self.calls)

    def user(self, at):
        return self.memory.bytes_at(at, 20)

    def mode(self, m):
        if m.regs[x.RDI] != STATE:
            raise x.Halt("unexpected mode lookup")
        m.regs[x.RAX] = self.modes[self.user(m.regs[x.RSI])]

    def perps(self, m):
        """None, or a list. Here only whether there is one counts."""
        user = self.user(m.regs[x.RDX])
        if [m.regs[r] for r in (x.RSI, x.RCX, x.R8)] != [STATE, 1, 1]:
            raise x.Halt("unexpected margin check")
        self.done.append("margin:" + scan.short(user))
        answers = self.case["checked"][user][1]
        risk = answers[self.asked[user]]
        self.asked[user] += 1
        out = m.regs[x.RDI]
        if risk:
            m.memory.put_bytes(out, words(2, self.take(16), 2) if risk == 1 else words(0, 8, 0))
        else:
            m.memory.put_bytes(out, words(NICHE))

    def cancel(self, m):
        user = self.user(m.regs[x.RSI])
        if [m.regs[r] for r in (x.RDI, x.RDX, x.R8, x.R9)] != [STATE, 2, 0xD, 0]:
            raise x.Halt("unexpected cancellation")
        self.done.append("cancel:" + scan.short(user))
        change = self.case["checked"][user][2]
        if change is not None:  # the removal could change anything; here it changes the debt of one account in token 0
            user, debt = change if type(change) is tuple else (user, change)
            at = next(at for at, key in self.walk(USERS, base.USER_NODE, 20)[0] if key == user)
            at = next(at for at, key in self.walk(at, trading.POSITION_NODE)[0] if key == bytes(8))
            m.memory.write(at + 8, 8, debt)

    def settle(self, m):
        memory = m.memory
        context, data, count, sides, none, code, pushed = (
            *(m.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9)), memory.read(m.regs[x.RSP] + 8, 8))
        if (context, none) != (planner.SPOT, 0) or memory.bytes_at(sides, 0x21) != b"\1" + bytes(32) or self.waiting:
            raise x.Halt("unexpected settlement")
        rows = [memory.bytes_at(data + trades.RECORD_SIZE * at, trades.RECORD_SIZE) for at in range(count)]
        users = {row[trades.SIDE + 0x100:trades.SIDE + 0x114] for row in rows}
        if len(users) != 1 or memory.bytes_at(pushed, 24) != words(0, 8, 0):
            raise x.Halt("unexpected trades")
        trades.USER, = users
        self.done.append("trades:%s:%s:%s" % (scan.short(trades.USER), {0x80008: "all", 0x90009: "part"}[code], "+".join(map(self.record, rows))))
        memory.put_bytes(pushed, words(0x51, 0x52, 0x53))
        self.waiting = True

    def events(self, m):
        if not self.waiting or m.memory.bytes_at(m.regs[x.RDI], 24) != words(0x51, 0x52, 0x53) or m.regs[x.RSI] != STATE:
            raise x.Halt("unexpected events")
        self.waiting = False

    def hash_user(self, m):
        if (m.regs[x.RDI], m.regs[x.RSI]) != (0x5EED1, 0x5EED2):
            raise x.Halt("unexpected seeds")
        self.hashed = self.user(m.regs[x.RDX])
        m.regs[x.RAX] = 0x1234

    def entry(self, m):
        if (m.regs[x.RSI], m.regs[x.RDX], self.user(m.regs[x.RCX])) != (BY_USER, 0x1234, self.hashed):
            raise x.Halt("unexpected lookup")
        m.memory.put_bytes(m.regs[x.RDI], words(0xE417) + self.hashed)

    def counts(self, m):
        if m.memory.read(m.regs[x.RDI], 8) != 0xE417:
            raise x.Halt("unexpected entry")
        m.regs[x.RAX] = self.counted.setdefault(self.user(m.regs[x.RDI] + 8), None) or self.new_counts(self.user(m.regs[x.RDI] + 8))

    def new_counts(self, user):
        self.counted[user] = at = self.counters + 0xD0 * len([1 for found in self.counted.values() if found])
        self.memory.put_bytes(at, bytes(0xC8))
        return at

    def count_row(self, at):
        memory, start = self.memory, self.case["counted"]
        row = [memory.read(at + field, 8) for field in COUNT_FIELDS]
        for field in range(0, 0xC8, 8):
            if field not in COUNT_FIELDS and memory.read(at + field, 8) != (0 if at != TOTALS else start):
                raise x.Halt("another counter changed")
        return "/".join(map(str, row))

    def accounts(self):
        rows, nodes = self.walk(USERS, base.USER_NODE, 20)
        found = {}
        for at, key in rows:
            found[key], more = self.rows_of(at)
            nodes |= more
        return found, nodes

    def step_all(self, case, layout):
        self.case = case
        memory, self.done, self.waiting, self.counted = self.memory, [], False, {}
        self.prepare([row[:2] for row in case["tokens"]], case["users"], case["reserves"], layout)
        memory.statics[ONCE] = 0
        self.place_meta(case["tokens"], case["pairs"])
        rows = [words(key, total, 0x5555, 0x6666) for key, total in sorted(case["balances"].items())]
        self.place(base.OWN, rows, 0x18, trading.BALANCE_NODE, layout % 2)
        entry = self.take(0x70)
        memory.put_bytes(entry, memory.bytes_at(base.OWN, 0x20) + bytes(0x38) + SYSTEM)
        memory.put_bytes(trading.BALANCES, words(1, entry, 1))
        entries = self.take(0x30 * len(case["caps"]) + 1)
        for at, (key, cap) in enumerate(case["caps"].items()):
            memory.put_bytes(entries + 0x30 * at, words(1, cap, 0x7777, 0x7777, 0x1234, key))
        memory.put_bytes(planner.CAPS, words(8, entries, len(case["caps"])))
        memory.write(scan.ENABLED, 1, case["enabled"])
        memory.write(EXEMPT, 1, case["exempt"])
        memory.write(trades.NEXT_ORDER, 8, ORDER)
        memory.put_bytes(SEEDS, words(0x5EED1, 0x5EED2))
        memory.put_bytes(TOTALS, words(*(case["counted"],) * 25))
        memory.put_bytes(REFUSED, words(0, 0, 0))
        self.place_set(sorted(case["refused"]))
        self.modes, self.asked = {}, dict.fromkeys(case["users"], 0)
        for user in case["users"]:
            self.modes[user] = at = self.take(0x40)
            memory.write(at + 0x3C, 1, case["checked"].get(user, (1,))[0])
        self.counters = self.take(0xD0 * len(case["users"]) + 1)
        self.regs = [x.POISON] * 16
        self.regs[x.RSP] = frame = x.STACK_TOP - 0x1000 & ~15
        time = self.take(16)
        memory.put_bytes(time, TIME)
        for at, value in ((0x18, STATE), (0x20, planner.SPOT), (0x30, STATE + 0x670), (0x118, time), (0x1E8, NICHE + 1)):
            memory.write(frame + at, 8, value)
        self.place_refused()
        changing = self.accounts()[1] | self.walk(REFUSED_MAP, SET_NODE, 20)[1]
        fixed, before = set(self.live) - changing, bytearray(memory.bytes_at(STATE, STATE_SIZE))
        pc, limit = START, self.step_limit
        try:
            while pc not in ENDS:
                limit -= 1
                if limit < 0:
                    raise x.Halt("step limit")
                row = self.cache.get(pc)
                if row is None:
                    row = self.cache[pc] = x.decode(self.read_code, pc)
                self.seen.add(pc)
                pc = self.step(row)
        except x.Panicked as stop:
            return ("panic:%s" % stop,) + ("-",) * 5
        if self.regs[x.RSP] != frame or self.waiting:
            raise x.Halt("unbalanced stack or trades without events")
        after = bytearray(memory.bytes_at(STATE, STATE_SIZE))
        for at, size in ((USERS, 0x20), (trades.NEXT_ORDER, 8), (scan.ENABLED, 1), (TOTALS, 0xC8), (REFUSED, 0x18)):
            after[at - STATE:at - STATE + size] = before[at - STATE:at - STATE + size]
        if after != before:
            raise x.Halt("the state changed elsewhere")
        self.place_refused()
        found, nodes = self.accounts()
        refused, more = self.walk(REFUSED_MAP, SET_NODE, 20)
        self.finish(fixed | nodes | more)
        result = "%d:%d" % (memory.read(scan.ENABLED, 1), memory.read(trades.NEXT_ORDER, 8))
        by_user = " ".join("%s=%s" % (scan.short(key), self.count_row(at)) for key, at in sorted(self.counted.items()))
        return (result, " ".join(self.done) or "-", shown_users(found), " ".join(scan.short(key) for _, key in refused) or "-",
                self.count_row(TOTALS), by_user or "-")

    def place_set(self, keys):
        """One leaf, or a root with leaves."""
        if not keys:
            return
        memory = self.memory

        def node(items, size):
            at = self.take(size)
            memory.write(at, 8, 0)
            memory.write(at + 0xE6, 2, len(items))
            for index, key in enumerate(items):
                memory.put_bytes(at + 8 + 20 * index, key)
            return at

        if len(keys) <= 11:
            memory.put_bytes(REFUSED, words(node(keys, 0xE8), 0, len(keys)))
            return
        root = node(keys[6::7], 0xE8 + 96)
        for edge in range(len(keys) // 7 + 1):
            child = node(keys[7 * edge:7 * edge + 6], 0xE8)
            memory.write(child, 8, root)
            memory.write(child + 0xE4, 2, edge)
            memory.write(root + 0xE8 + 8 * edge, 8, child)
        memory.put_bytes(REFUSED, words(root, 1, len(keys)))

    def place_refused(self):
        """The set as `walk` expects a map."""
        self.memory.put_bytes(REFUSED_MAP, words(NICHE) + self.memory.bytes_at(REFUSED, 24))


STATE_SIZE = 0xB90  # the part of the state that is compared, up to the set of refused accounts
REFUSED_MAP = trades.planner.USER_AT + 0x40
A, B, C, D = (scan.address(number) for number in (0x11, 0x22, 0x33, 0x44))
FLAT = ((8, 8, ()), (2, 8, (0,)), (2, 8, (1,)), (2, 8, (2,)), (2, 8, ()), (2, 8, (3,)))
PAIRS = ((1, 0), (2, 0), (3, 0), (5, 0))
PX = 100 * 10 ** 6  # the price at which these tokens are worth the same as token 0


def rates(**special):
    rows = {0: (None, 100, SCALE, SCALE), 1: (SCALE // 2, PX, SCALE, SCALE), 2: (4 * SCALE // 5, PX, SCALE, SCALE),
            3: (SCALE // 4, PX, SCALE, SCALE), 4: (None, PX, SCALE, SCALE), 5: (SCALE, PX, SCALE, SCALE)}
    rows.update({int(name[1:]): row for name, row in special.items()})
    return {token: base.pool(ltv=row[0], px=row[1], borrow_index=row[2], supply_index=row[3])[0] for token, row in rows.items() if row}


def weight(ltv, extra):
    if 2 * ltv >= SCALE:
        return (extra * SCALE + ltv) // (extra + 1)
    return (extra + 1) * ltv * SCALE // (SCALE + extra * ltv)


def cases():
    def case(users, checked=None, caps=None, balances=None, refused=(), enabled=1, exempt=0, counted=5, tokens=FLAT, pairs=PAIRS, **special):
        """`checked` has the mode, the answers of the margin checks, and the debt after the cancellation, perhaps of another account."""
        return dict(users=users, checked=checked or {}, caps=caps or {}, balances=balances or {}, refused=refused, enabled=enabled,
                    exempt=exempt, counted=counted, tokens=tokens, pairs=pairs, reserves=rates(**special))

    def owes(debt, supply=130 * E8, token=1):
        return {0: (debt * 7 // 8, debt, 0, 0), token: (0, 0, supply * 9 // 11, supply)}

    def band(ltv, worth, at):
        """A debt at `at` hundredths of the way from where liquidation starts to where everything is taken."""
        low, high = (worth * weight(ltv, extra) // SCALE for extra in (1, 2))
        return low + (high - low) * at // 100

    # A supply of 130 at an LTV of one half: part is taken for debts above 97.5, and everything above 108.3.
    part, full, fine, small = owes(100 * E8), owes(128 * E8), owes(50 * E8), owes(999999, 10 ** 6 + 2 * 10 ** 5 + 10 ** 5 // 2)
    kinds = {"part": part, "full": full, "small": small}
    for enabled in (0, 1):
        yield case({A: part, B: fine, SYSTEM: {}}, enabled=enabled)
        yield case({}, enabled=enabled)
    for first, second in itertools.product((part, full, fine, small), repeat=2):
        yield case({A: first, B: second, SYSTEM: owes(1, 5)})
    # Accounts whose mode asks for a check of the perps first, with the answers before and after the cancellation.
    for held in kinds.values():
        for mode in (0, 1, 2, 3, 4, 5):
            for exempt in (0, 1, 2, 3):
                yield case({A: held}, {A: (mode, (1, 1), None)}, exempt=exempt)
        for before, after in itertools.product((0, 1, 2), repeat=2):
            for left in (None, 0, 50 * E8, 10 ** 5, 100 * E8, 10 ** 12):
                yield case({A: held, B: part}, {A: (4, (before, after), left)})
    for left in (999998, 999999, 10 ** 6, 10 ** 6 + 1):  # the least debt of which a part is taken
        yield case({A: small}, {A: (4, (1, 1), left)})
        yield case({A: small, B: part}, {A: (4, (1, 1), (B, left)), B: (4, (1, 1), None)})
    # The cancellation for one account changes the next one before its check.
    for held in (part, full):
        for left in (0, 50 * E8, 99 * E8, 100 * E8, 10 ** 5, 10 ** 12, MAX):
            for answers in ((0, 0), (1, 0), (1, 1)):
                yield case({A: part, B: held, C: part}, {A: (4, (1, 1), (B, left)), B: (4, answers, None)})
    for left in (None, 50 * E8, 100 * E8):  # a status from before the removal, which then mends the debt or not
        for answers in ((0, 0), (1, 1)):
            yield case({A: part, B: part, C: part}, {A: (4, (1, 1), (B, MAX)), B: (4, answers, left)})
    # Each group of counters, up to the point where they saturate.
    for counted in (0, MAX - 1, MAX):
        for held in kinds.values():
            for answers in ((0, 0), (1, 0), (1, 1)):
                for left in (None, 50 * E8):
                    yield case({A: held, C: full}, {A: (4, answers, left)}, counted=counted)
    # An account that the plan refuses goes into the set. So does one whose debts cannot be covered.
    broke = {0: (1, 90 * E8, 0, 0), 5: (0, 0, 1, 90 * E8 - 1)}  # LTV of one
    for held in (broke, {0: (1, 2 * 10 ** 6, 0, 0)}, {0: (1, 2 * 10 ** 6, 0, 0), 4: (0, 0, 5, 10 ** 12)}):
        for checked in (None, {A: (4, (1, 1), None)}):
            yield case({A: held, B: part}, checked)
    thin = owes(96 * E8, 100 * E8, 5)
    high = {"t5": (99 * SCALE // 100, PX, SCALE, SCALE)}
    for debt in (9850, 9900, 9934, 9940, 9950, 9966, 9970, 9990, 10000):
        yield case({A: owes(debt * 10 ** 6, 100 * E8, 5), B: thin}, **high)
    for count in (0, 1, 5, 10, 11, 12, 13, 40):  # the set grows
        refused = tuple(scan.address(7 * at + 3) for at in range(count))
        for user in (scan.address(1), scan.address(7 * (count // 2) + 3), scan.address(0x9999)):
            yield case({user: {0: (1, 2 * 10 ** 6, 0, 0), 4: (0, 0, 5, 10 ** 12)}}, refused=refused)
            yield case({user: owes(9960 * 10 ** 6, 100 * E8, 5)}, refused=refused, **high)
    # A status ends the step and switches borrow-lend off. What was done before it stays.
    for gone in range(6):
        for users in ({A: part, B: full, C: {gone: (1, 2, 3, 4)}}, {A: {gone: (1, 2, 3, 4)}, B: full}):
            yield case(users, {A: (4, (1, 0), None)}, **{"t%d" % gone: None})
    for left in (10 ** 18, 10 ** 17 * 2, MAX):  # only the cancellation makes the debt too large
        for answers in ((0, 0), (1, 1), (1, 0)):
            yield case({A: full, B: part, C: part}, {B: (4, answers, left)})
    # The second look after the trades. Only accounts that were checked are counted.
    for debt in (87, 97, 98, 99, 100, 102, 104, 106, 108, 109, 115, 125, 131, 150):
        for checked in (None, {A: (4, (1, 1), None)}):
            yield case({A: owes(debt * E8)}, checked)
            yield case({A: owes(debt * E8), SYSTEM: owes(3, 4)}, checked, caps={1: 100 * E8}, balances={1: E8})
    for ltv in (5, 20, 40, 49, 50, 60, 75, 80, 90, 95, 98, 99):
        for at in (1, 25, 50, 75, 99):
            rate = ltv * SCALE // 100
            debt = band(rate, 100 * E8, at)
            yield case({A: owes(debt, 100 * E8, 5), B: owes(debt, 100 * E8)}, {A: (4, (1, 1), None), B: (4, (0, 1), None)},
                       t5=(rate, PX, SCALE, SCALE), t1=(rate, PX, SCALE, SCALE))
    # All plans are made before the first is carried out, so each sees the liquidator as it was.
    crowd = {scan.address(0x100 + at): (part, full, fine, small)[at % 4] for at in range(100)}
    for count in (3, 4, 5, 9, 17, 40, 100):
        users = dict(list(crowd.items())[:count])
        for caps in (None, {1: 60 * E8}):
            yield case({**users, SYSTEM: owes(7, 9)}, caps=caps)
            yield case(users, {user: (4, (at % 3, at % 2), None) for at, user in enumerate(users)}, caps=caps)
    last = max(crowd)  # a list that is a tree, with and without a status at its end
    for left in (None, MAX):
        yield case(crowd, {last: (4, (1, 1), left)})
    # Trades: no pair, several supplies, and tokens whose metadata panics.
    several = {0: (5, 250 * E8, 0, 0), 1: (0, 0, 7, 100 * E8), 2: (0, 0, 8, 90 * E8), 4: (0, 0, 9, E8), 5: (0, 0, 6, 91 * E8)}
    for debt in (240, 250, 255, 262, 275, 290):
        yield case({A: {**several, 0: (5, debt * E8, 0, 0)}, B: part})
        yield case({A: {**several, 0: (5, debt * E8, 0, 0)}}, {A: (4, (1, 1), None)})
    yield case({A: part, B: full}, tokens=(*FLAT[:1], (2, 8, ()), *FLAT[2:]))
    for decimals in ((8, 7), (0, 20)):
        yield case({A: part, B: full}, {A: (4, (1, 1), None)}, tokens=(*FLAT[:1], (*decimals, (0,)), *FLAT[2:]))
    rng = random.Random(2880)
    for at in range(250):
        special = {"t%d" % token: (rng.choice((None, rng.randrange(SCALE // 3, SCALE + 1))), PX * rng.randrange(50, 200) // 100,
                                   SCALE + rng.randrange(SCALE), SCALE + rng.randrange(SCALE)) for token in range(1, 6)}
        users, checked = {}, {}
        for user in rng.sample((A, B, C, D, SYSTEM), rng.randrange(1, 6)):
            supplies = {token: rng.randrange(1, 200 * E8) for token in rng.sample(range(1, 6), rng.randrange(1, 4))}
            worth = [(amount * special["t%d" % token][1] // PX * special["t%d" % token][3] // SCALE, special["t%d" % token][0])
                     for token, amount in supplies.items()]
            at = rng.choice((-200, 1, 10, 30, 50, 70, 90, 150))
            users[user] = {0: (1, max(0, sum(band(rate, value, at) for value, rate in worth if rate)), 0, 0)}
            users[user].update({token: (0, 0, amount // 2, amount) for token, amount in supplies.items()})
            if rng.random() < 0.6:
                checked[user] = 4, (rng.randrange(3), rng.randrange(3)), rng.choice((None, None, users[user][0][1] * rng.randrange(80, 101) // 100))
        yield case(users, checked, {token: rng.randrange(10 ** 12) for token in rng.sample(range(6), rng.randrange(4))},
                   {token: rng.randrange(10 ** 11) for token in rng.sample(range(6), rng.randrange(4))}, **special)


def shown_users(users):
    return " ".join("%s=%s" % (scan.short(user), transfer.shown(held).replace(" ", ",")) for user, held in sorted(users.items())) or "-"


def change_of(user, change):
    return "-" if change is None else "%s/%d" % ((scan.short(change[0]), change[1]) if type(change) is tuple else (scan.short(user), change))


def rows(rig, layouts=range(4)):
    for case in cases():
        result = base.agree(rig.step_all(case, layout) for layout in layouts)
        checked = " ".join("%s=%d:%d:%d:%s" % (scan.short(user), mode, *(answer > 0 for answer in answers), change_of(user, change))
                           for user, (mode, answers, change) in sorted(case["checked"].items())) or "-"
        special = " ".join("%d:%s" % (token, base.joined((("-" if row[0] is None else row[0]), row[1], row[6], row[8])))
                           for token, row in sorted(case["reserves"].items()) if any(token in held for held in case["users"].values()))
        spots = ",".join("%d/%d/%s" % (size, wei, "+".join(map(str, listed))) for size, wei, listed in case["tokens"])
        yield "\t".join(("%d:%d:%d:%s %s" % (case["enabled"], case["exempt"], case["counted"], spots, special), shown_users(case["users"]), checked,
                         trades.joined(sorted(case["caps"].items())), trades.joined(sorted(case["balances"].items())),
                         " ".join(map(scan.short, case["refused"])) or "-", *result))


CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x2BE7D9E + 6, 0x00, 0x01),  # borrow-lend is switched off
    (0x2BE8A1D + 3, 0x04, 0x03),  # the mode of the accounts that are checked
    (0x2BE8A2C + 6, 0x01, 0x02),  # the bit that exempts them
    (0x2BE8AB9 + 2, 0x45, 0x44),  # which group counts a recovered account
    (0x2BE8B2C + 4, 0x10, 0x08),  # and where, for the account
    (0x2BE8AD4 + 2, 0x44, 0x45),  # saturation
    (0x2BE8D9E + 3, 0x02, 0x01),  # only the perps are at risk
    (0x2BE8E12 + 2, 0x45, 0x44),  # the group of a confirmed account
    (0x2BE8EBD + 2, 0x45, 0x44),  # and of a planned one
    (0x2BE8F31 + 2, 0x01, 0x00),  # whether it was checked
    (0x2BE8F66 + 2, 0x45, 0x44),  # the group of a healthy account
    (0x2BE8C1B + 2, 0x01, 0x00),  # the flag for the planner
    (0x2BE981C + 2, 0x44, 0x45),  # the word that goes with the trades
    (0x2BE99B4 + 1, 0x97, 0x92),  # the second look
    (0x2BE99BF + 1, 0x97, 0x92),
    (0x2BE99CF + 1, 0x84, 0x85),  # it counts only accounts that were checked
    (0x2BE99E7 + 2, 0x45, 0x44),
    (0x2C38DC6 + 3, 0x02, 0x01),  # healthy means no flag
    (0x2C38E61 + 2, 0x0D, 0x0C),  # the reason for the removal
    (0x2C38F02 + 1, 0x85, 0x84),  # a status from before the removal stays
    (0x2C38FE9 + 3, 0x02, 0x01),  # recovered means no flag
    (0x2C39039 + 3, 0x40, 0x41),  # the least debt of which a part is taken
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
        except (x.Halt, x.EvidenceError, x.Panicked, ValueError, KeyError, IndexError, StopIteration) as error:
            stopped = str(error).split(":")[0] or type(error).__name__
        if changed is None and not stopped:
            raise x.EvidenceError("control %#x has no effect" % address)
        controls.append({"va": hex(address), "from": original, "to": replacement, "first_row_changed": changed, "stopped": stopped})
    bodies = {}
    for start, end in (*PIECES, image.exact_fde(RECHECK)):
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
