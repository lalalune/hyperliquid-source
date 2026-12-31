#!/usr/bin/env python3
"""RE-010: interpret how node #115 finds the borrow-lend accounts to liquidate and marks the backstop liquidator short.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x3698ee0 from entry to return, with the account value
0x369d2c0 and the map, sort and collection code below it, and the stretch 0x2be7db7..0x2be7fc5 of begin_block.

    python3 research/work-items/RE-010-node115-liquidation-scan/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-liquidation-scan/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import importlib.util
import json
import random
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
MAX, STATE, SYSTEM, OWN, SCALE, E8 = base.MAX, base.STATE, base.SYSTEM, base.OWN, base.SCALE, base.E8
META, USERS, TOKENS, pool = base.META, base.USERS, base.TOKENS, base.pool

DATA = ROOT / "src/exchange/tests/data"
RESULT = PACKET / "verification.json"
SCAN, COLLECT, ACCOUNT, VALUES = 0x3698EE0, 0x3C6D480, 0x3876B80, 0x369D2C0
FOLD, FOLD_TREE, MARGIN, CHECK, CHECK_END = 0x3EBF010, 0x3EC10B0, 0x4215880, 0x2BE7DB7, 0x2BE7FC5
JOIN, WORKER, REGISTRY, NOW = 0x3B91740, 0x5BBD780, 0x5BBC210, 0x5C842E0  # hooks
UNSIGNED = 0x1680C30  # the panic for a word that does not fit a signed one
SLOTS = {0x64DF6A0: UNSIGNED, 0x64E7958: SCAN, 0x64E71A0: MARGIN, 0x64E6498: 0x369A210, 0x64E4E70: REGISTRY, 0x64E9170: 0x36EC7A0,
         0x64E8C90: 0x43BC9F0}
ENABLED, SHORT, LIMIT = STATE + 0x7BC, STATE + 0x7BD, STATE + 0x7B0
CANDIDATE_NODE = (0, 8, 0xE8, 1, 0xE4, 0xF8)
NICHE = upsert.NICHE


class Rig(base.Rig):
    scan_under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.calls.update({JOIN: self.join, WORKER: self.worker, NOW: self.stop})
        self.slots.update({REGISTRY: self.threads, UNSIGNED: self.panic("signed")})
        if Rig.scan_under is None:
            Rig.scan_under = text.closure(image, (SCAN, FOLD, MARGIN, 0x369A210, base.VALUES),
                                          {*self.slots, *self.calls, text.UNWIND})
        self.real = (self.real | Rig.scan_under) - {JOIN, WORKER, NOW, UNSIGNED}
        self.step_limit = 3000000

    # The thread pool: no worker is current, and the registry counts zero threads, so a fold never splits its input.
    def worker(self, m):
        m.regs[x.RAX] = self.pool

    def threads(self, m):
        m.regs[x.RAX] = self.pool + 8

    def join(self, m):
        """rayon::join on the two halves of a ring buffer, one after the other on this thread."""
        memory, out, pair = m.memory, m.regs[x.RDI], m.regs[x.RSI]
        for job, result in ((0x20, 0), (0, 0x18)):
            at, count, consumer, splitter = (memory.read(pair + job + 8 * word, 8) for word in range(4))
            self.nested(FOLD, {x.RDI: out + result, x.RSI: count, x.RDX: 0, x.RCX: 0, x.R8: 1, x.R9: at},
                        (count, consumer, splitter))

    def nested(self, entry, args, stack):
        regs, flags = list(self.regs), (self.cf, self.zf, self.sf, self.of, self.pf)
        self.regs = [x.POISON] * 16
        self.regs[x.RSP] = regs[x.RSP] - 0x200 & ~15
        for register, value in args.items():
            self.regs[register] = value
        for value in reversed(stack):
            self.push(value)
        self.push(x.RETURN_SENTINEL)
        pc = entry
        while pc != x.RETURN_SENTINEL:
            row = self.cache.get(pc)
            if row is None:
                row = self.cache[pc] = x.decode(self.read_code, pc)
            self.seen.add(pc)
            pc = self.step(row)
        self.regs = regs
        self.cf, self.zf, self.sf, self.of, self.pf = flags

    def stop(self, m):
        raise StopIteration

    def position_rows(self, positions):
        """The first and third words of a position are carried, not read."""
        return [words(token, 0x7777, borrow, 0x7777, supply) for token, (borrow, supply) in sorted(positions.items())]

    def place_all(self, users, layout):
        """Every account with its positions. The maps inside the rows alternate between trees and rings."""
        memory, rows = self.memory, []
        for at, (key, positions) in enumerate(sorted(users.items())):
            self.place(OWN, self.position_rows(positions), 0x20, trading.POSITION_NODE, (layout + at) % 2)
            rows.append((key, memory.bytes_at(OWN, 0x20) + base.CARRIED))
        if layout % 2:
            self.ring(USERS, [key + bytes(4) + data for key, data in rows], 0x50, max(1, len(rows) + layout // 2),
                      len(rows) // 3 * (layout // 2))
            return
        parent, keys, values, size, tail, edges = base.USER_NODE

        def node(items, inner):
            at = self.take(edges + 96 * inner)
            memory.write(at + parent, 8, 0)
            memory.write(at + tail + 2, 2, len(items))
            for index, (key, data) in enumerate(items):
                memory.put_bytes(at + keys + 20 * index, key)
                memory.put_bytes(at + values + size * index, data)
            return at

        root, height = 0, 0
        if len(rows) > 8:
            root, height = node(rows[8::9], True), 1
            for edge in range(len(rows) // 9 + 1):
                child = node(rows[9 * edge:9 * edge + 8], False)
                memory.write(child + parent, 8, root)
                memory.write(child + tail, 2, edge)
                memory.write(root + edges + 8 * edge, 8, child)
        elif rows:
            root = node(rows, False)
        memory.put_bytes(USERS, words(NICHE, root, height, len(rows)))

    def prepare(self, tokens, users, reserves, layout):
        self.setup(tokens, {}, {token: (row, (0, 0, 0)) for token, row in reserves.items()}, layout % 2)
        self.pool = self.take(0x20)
        registry = self.take(0x300)
        self.memory.put_bytes(self.pool, words(0, registry))
        self.memory.write(registry + 0x208, 8, 0)
        self.place_all(users, layout)

    def scan(self, case, layout):
        tokens, users, reserves = case
        self.prepare(tokens, users, reserves, layout)
        memory = self.memory
        kept, before = set(self.live), memory.bytes_at(STATE, base.votes.STATE_SIZE)
        try:
            self.run(SCAN, {x.RDI: text.OUT, x.RSI: STATE + 0x670, x.RDX: META})
        except x.Panicked as stop:
            return "panic:%s" % stop
        if memory.bytes_at(STATE, base.votes.STATE_SIZE) != before:
            raise x.Halt("the state changed")
        if memory.read(text.OUT, 8) == NICHE + 1:
            self.finish(kept)
            return str(memory.read(text.OUT + 8, 1))
        found, nodes = self.candidates()
        self.finish(kept | nodes)
        return "ok:" + (" ".join("%s%s" % ("+-"[not flag], short(key)) for key, flag in found) or "-")

    def candidates(self):
        memory = self.memory
        first, pointer, third, count = (memory.read(text.OUT + 8 * word, 8) for word in range(4))
        if first != NICHE:
            rows = [memory.bytes_at(pointer + (third + at) % first * 21, 21) for at in range(count)]
            return [(row[:20], row[20]) for row in rows], {pointer} if first else set()
        entries, nodes = self.walk(text.OUT, CANDIDATE_NODE, 20)
        return [(key, memory.read(at, 1)) for at, key in entries], nodes

    def same_value(self, case, layout):
        """0x369d2c0 returns what 0x2bbc750 returns when no token is excluded."""
        found = []
        for entry, more in ((VALUES, {}), (base.VALUES, {x.R8: 0})):
            self.setup(*case[:3], layout)
            try:
                self.run(entry, {x.RDI: text.OUT, x.RSI: OWN, x.RDX: base.RESERVES, x.RCX: META, **more})
            except x.Panicked as stop:
                found.append(str(stop))
                continue
            failed = self.memory.read(text.OUT, 1)
            found.append(self.memory.bytes_at(text.OUT, 2) if failed else self.memory.bytes_at(text.OUT + 8, 48))
        return base.agree(found)

    def check(self, case, layout):
        short, limit, tokens, positions, reserves = case
        users = {} if positions is None else {SYSTEM: positions}
        self.prepare(tokens, {bytes([0xAA] * 20): {}, **users}, reserves, layout)
        memory = self.memory
        memory.write(ENABLED, 1, 1)
        memory.write(SHORT, 1, short)
        memory.write(LIMIT, 8, limit)
        kept, before = set(self.live), memory.bytes_at(STATE, base.votes.STATE_SIZE)
        self.regs = [x.POISON] * 16
        self.regs[x.RSP] = frame = x.STACK_TOP - 0x1000 & ~15
        memory.write(frame + 0x18, 8, STATE)
        memory.write(frame + 0x30, 8, STATE + 0x670)
        pc = CHECK
        try:
            while pc != CHECK_END:
                row = self.cache.get(pc)
                if row is None:
                    row = self.cache[pc] = x.decode(self.read_code, pc)
                self.seen.add(pc)
                pc = self.step(row)
        except x.Panicked as stop:
            return "panic:%s" % stop
        self.finish(kept)
        after = memory.bytes_at(STATE, base.votes.STATE_SIZE)
        at = ENABLED - STATE
        if after[:at] != before[:at] or after[at + 2:] != before[at + 2:]:
            raise x.Halt("the state changed outside the two switches")
        return "%d/%d" % (after[at], after[at + 1])


PAR = 100  # the price at which tokens of 8 decimals are worth the same as token 0


def address(number):
    return number.to_bytes(20, "big")


def after(number):
    return (int.from_bytes(SYSTEM, "big") + number).to_bytes(20, "big")


def rates(**special):
    """(LTV, oracle price, borrow index, supply index) of six tokens as whole reserves; `t2=...` replaces that of token 2."""
    rows = {0: (None, PAR, SCALE, SCALE), 1: (SCALE // 2, PAR, SCALE, SCALE), 2: (4 * SCALE // 5, PAR, SCALE, SCALE),
            3: (SCALE // 4, PAR, SCALE, SCALE), 4: (None, PAR, SCALE, SCALE), 5: (SCALE, PAR, SCALE, SCALE)}
    rows.update({int(name[1:]): row for name, row in special.items()})
    return {token: pool(ltv=row[0], px=row[1], borrow_index=row[2], supply_index=row[3])[0] for token, row in rows.items() if row}


FLAT = ((8, 8),) * 6  # every token is worth the same as token 0, so shares, wei and value are equal
BAD = ((8, 7), (0, 20))


def weights(amount, ltv):
    """Where the three weighted sums lie. Only used to place cases next to them."""
    half = 2 * ltv >= SCALE
    shares = (ltv, (SCALE + ltv) // 2, (2 * SCALE + ltv) // 3) if half else (
        ltv, 2 * ltv * SCALE // (SCALE + ltv), 3 * ltv * SCALE // (SCALE + 2 * ltv))
    return [amount * share // SCALE for share in shares]


def scan_cases():
    def case(users, tokens=FLAT, **special):
        return tokens, users, rates(**special)

    yield case({})
    yield case({address(1): {}})
    # Debts next to each weighted sum, for small and large accounts. From 1,000,000 on the flag is set.
    for token, ltv in ((1, SCALE // 2), (2, 4 * SCALE // 5), (3, SCALE // 4), (5, SCALE)):
        for amount in (0, 3, 1000, 10 ** 6, 1250000, 2 * 10 ** 6, 4 * 10 ** 6, 10 ** 9 + 7, 10 ** 13):
            debts = sorted({max(0, edge + more) for edge in (*weights(amount, ltv), 10 ** 6) for more in (-1, 0, 1)})
            yield case({address(at + 1): {0: (debt, 0), token: (0, amount)} for at, debt in enumerate(debts)})
    # A supply without an LTV does not count, and a debt in the token supplied is not netted.
    yield case({address(1): {0: (E8, 10 * E8)}, address(2): {4: (E8, 10 * E8)}, address(3): {1: (E8, E8)}, address(4): {5: (E8, E8)},
                address(5): {5: (E8 + 1, E8)}, address(6): {0: (E8, 0), 1: (0, E8), 5: (0, E8 // 2)}})
    # The liquidator itself is left out, but not its neighbours.
    for owes in ({0: (E8, 0)}, {0: (E8, 0), 2: (0, 115 * E8 // 100)}, {}, {0: (0, E8)}):
        yield case({key: owes for key in (address(1), after(-1), SYSTEM, after(1), bytes([0xFF] * 20))})
        yield case({SYSTEM: owes})
    # Failures: the first by address is reported, the liquidator's too, and only after every account was valued.
    broken = {7: {1: (MAX, 0)}, 3: {2: (0, MAX)}, 9: {3: (1, 1)}}
    special = {"t1": (SCALE // 2, 10 ** 6, SCALE, SCALE), "t2": (SCALE // 2, 1, SCALE, 2 * SCALE), "t3": None}
    for order in ((7, 3, 9), (7, 9, 3), (3, 7, 9), (3, 9, 7), (9, 3, 7), (9, 7, 3)):
        yield case({address(at + 1): broken[status] for at, status in enumerate(order)}, **special)
        yield case({address(at + 5): broken[status] for at, status in enumerate(order)} | {address(1): {0: (E8, 0)}}, **special)
        yield case({address(1): {0: (E8, 0)}, SYSTEM: broken[order[0]], after(1): broken[order[1]]}, **special)
        yield case({after(-1): broken[order[0]], SYSTEM: broken[order[1]]}, **special)
    for at in (0, 8, 9, 20, 39):
        yield case({address(n + 1): broken[9] if n == at else {0: (E8, 0)} for n in range(40)}, **special)
    for count, at in ((40, 36), (80, 75), (80, 2)):  # after the result became a tree, and with a tree of outcomes
        yield case({address(n + 1): broken[9] if n == at else {0: (E8, 0)} for n in range(count)}, **special)
    for decimals in BAD:  # inconsistent metadata panics, whatever comes first
        for first, second in (({1: (1, 0)}, broken[9]), (broken[9], {1: (1, 0)}), ({0: (E8, 0)}, {1: (1, 0)}), ({0: (1, 0)}, {})):
            yield case({address(1): first, address(2): second}, tokens=(FLAT[0], decimals, *FLAT[2:]), t3=None)
    # Numbers of accounts: the result is a ring of up to 64 sorted rows, and a tree from there on.
    for count in (1, 2, 8, 9, 10, 20, 21, 22, 31, 32, 33, 34, 63, 64, 65, 66, 80):
        yield case({address(n * 0x1234567 + 5): {0: (E8 if n % 3 else 5, 0)} for n in range(count)})
        yield case({address(n * 0x1234567 + 5): {0: (E8, 0), 5: (0, E8 - n % 2)} for n in range(count)})
    rng = random.Random(3698)
    for _ in range(120):
        users = {}
        for _ in range(rng.randrange(1, 12)):
            held = {t: (rng.choice((0, 0, rng.randrange(10 ** rng.randrange(1, 12)))),
                        rng.choice((0, rng.randrange(10 ** rng.randrange(6, 13))))) for t in range(6) if rng.random() < 0.6}
            users[rng.randbytes(20)] = held
        yield TOKENS, users, rates(**{"t%d" % t: (rng.choice((None, rng.randrange(SCALE + 1))), rng.randrange(1, 10 ** 7),
                                                  SCALE + rng.randrange(SCALE), SCALE + rng.randrange(SCALE)) for t in range(6)})


def check_cases():
    top = 1 << 63

    def case(positions, limit=1000, tokens=FLAT, **special):
        for short in (0, 1):
            yield short, limit, tokens, positions, rates(**special)

    for limit in (0, 1, 1000, 1004, 10 ** 13 + 7):
        yield from case(None, limit)
        yield from case({}, limit)
        for short_by in sorted({max(0, edge + more) for edge in (0, limit * 4 // 5, limit) for more in (-1, 0, 1, 2)}):
            yield from case({0: (short_by, 0)}, limit)
            yield from case({0: (short_by + 77, 70), 2: (0, 7)}, limit)  # what is supplied counts in full, with or without an LTV
    yield from case({0: (0, 5)})
    # 0.8 of the limit as a double, at the ends of its range.
    for limit in (top - 1, top - 1024, (1 << 53) + 1, 5 * ((1 << 53) + 1)):
        for debt in (limit * 4 // 5 - 1500, limit * 4 // 5 - 1, limit * 4 // 5, limit * 4 // 5 + 1, limit * 4 // 5 + 1500, limit):
            if debt < 9 * 10 ** 16:
                yield from case({0: (debt, 0)}, limit)
    for limit in (top, MAX):  # the limit has to fit a signed word
        yield from case({0: (5, 0)}, limit)
        yield from case({0: (0, 5)}, limit)
    for positions in ({1: (1, 1)}, {1: (MAX, 0)}, {2: (0, MAX)}):  # no value: borrow-lend is switched off
        yield from case(positions, t1=None if positions == {1: (1, 1)} else (SCALE, 10 ** 6, SCALE, SCALE),
                        t2=(SCALE, 1, SCALE, 2 * SCALE))
    for decimals in BAD:
        yield from case({1: (1, 0)}, tokens=(FLAT[0], decimals, *FLAT[2:]))
    # Sums of many tokens that do not fit a signed word.
    edge = 92233720368547757  # the largest value of one token
    many = ((8, 8),) * 106
    for side, ltv in ((0, None), (1, None), (1, SCALE)):
        for count in (99, 100, 101, 106):
            positions = {t: (edge, 0) if side == 0 else (0, edge) for t in range(count)}
            for short in (0, 1):
                yield short, 1000, many, positions, {t: pool(ltv=ltv, px=PAR)[0] for t in range(count)}
    for short in (0, 1):  # both kinds of supply fit, their sum does not
        positions = {t: (0, edge) for t in range(106)}
        yield short, 1000, many, positions, {t: pool(ltv=SCALE if t % 2 else None, px=PAR)[0] for t in range(106)}
    rng = random.Random(7950)
    for _ in range(100):
        held = {t: (rng.randrange(10 ** rng.randrange(1, 12)), rng.randrange(10 ** rng.randrange(1, 12))) for t in range(6)
                if rng.random() < 0.6}
        yield rng.randrange(2), rng.randrange(10 ** rng.randrange(1, 13)), TOKENS, held, rates(**{
            "t%d" % t: (rng.choice((None, rng.randrange(SCALE + 1))), rng.randrange(1, 10 ** 7), SCALE + rng.randrange(SCALE),
                        SCALE + rng.randrange(SCALE)) for t in range(6)})


def short(key):
    return "%x" % int.from_bytes(key, "big")


def used(reserves, *accounts):
    return base.shown({token: row for token, row in reserves.items() if any(token in held for held in accounts)}, rate)


def pair(row):
    return "%d/%d" % row


def rate(row):
    """LTV, oracle price, and the borrow and supply index."""
    return "/".join("-" if row[at] is None else str(row[at]) for at in (0, 1, 6, 8))


def packed(tokens):
    return "%dx%d/%d" % (len(tokens), *tokens[0]) if len(set(tokens)) == 1 else " ".join(map(pair, tokens))


def scan_rows(rig):
    for case in scan_cases():
        tokens, users, reserves = case
        result = base.agree(rig.scan(case, layout) for layout in range(4))
        accounts = ";".join("%s=%s" % (short(key), base.shown(held, pair)) for key, held in sorted(users.items())) or "none"
        yield "\t".join((packed(tokens), accounts, used(reserves, *users.values()), result))


def check_rows(rig):
    for case in check_cases():
        short, limit, tokens, positions, reserves = case
        result = base.agree(rig.check(case, layout) for layout in range(2))
        yield "\t".join((str(short), str(limit), packed(tokens), base.shown(positions, pair), used(reserves, positions or {}), result))


TABLES = {
    DATA / "liquidation_scan.tsv": ("tokens\taccounts\treserves\tresult", scan_rows),
    DATA / "liquidator_short.tsv": ("short\tlimit\ttokens\tpositions\treserves\tenabled_and_short", check_rows),
}
CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x3876BDD, 0x76, 0x72),  # a debt equal to the third sum is not beyond it
    (0x3876BEA, 0x77, 0x73),  # nor one equal to the second
    (0x3876BF4 + 2, 0x03, 0x01),  # accounts within the second sum are left alone, on both sides of the first
    (0x3876C32, 0x74, 0x75),  # the liquidator's own account
    (0x3876CEC + 3, 0x40, 0x41),  # the least debt for which amounts are worked out
    (0x3876CF3 + 1, 0x93, 0x97),  # it is enough
    (0x36991E0 + 1, 0x85, 0x84),  # a failure ends the scan
    (0x3699215 + 1, 0x84, 0x85),  # the liquidator is left out of the result
    (0x42158B3 + 2, 0xC8, 0xC0),  # debts count against the supply
    (0x42158C4, 0x74, 0x75),  # what has no LTV counts for the liquidator
    (0x2BE7E23 + 6, 0x00, 0x01),  # borrow-lend is switched off without a value
    (0x2BE7E9D + 4, 0x4B, 0x43),  # the factor 0.8
    (0x2BE7F9D, 0x78, 0x79),  # an account that is not short clears the mark
    (0x2BE7FA4 + 6, 0x00, 0x01),  # it clears it
    (0x2BE7FB3 + 1, 0x83, 0x87),  # short by exactly the limit does not set the mark
    (0x2BE7FBE + 6, 0x01, 0x00),  # it sets it
    (0x2BE8846 + 1, 0x82, 0x86),  # short by exactly 0.8 of the limit clears it
    (0x2BE8858 + 1, 0x85, 0x84),  # only a mark that is set is cleared
)


def control(image, address, original, replacement, tables):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
    for path, (_, rows) in list(TABLES.items())[::-1 if CHECK <= address < CHECK_END or address >> 12 == MARGIN >> 12 else 1]:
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
    values = [case for case in base.value_cases() if case[3] is None]
    for case in values:
        for layout in (0, 1):
            rig.same_value(case, layout)
    controls = [control(image, *row, tables) for row in CONTROLS]
    bodies = {}
    for start in (SCAN, COLLECT, ACCOUNT, VALUES, MARGIN, CHECK):
        start, end = (CHECK, CHECK_END) if start == CHECK else image.exact_fde(start)
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in rig.seen]}
    result = json.dumps({"target_sha256": x.SHA256, "bodies": bodies, "values_equal_to_0x2bbc750": len(values),
                         "controls": controls, "rows": {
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
    print("0x369d2c0 equals 0x2bbc750: %d cases" % len(values))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
