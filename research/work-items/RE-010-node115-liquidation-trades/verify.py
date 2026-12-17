#!/usr/bin/env python3
"""RE-010: interpret the trades that node #115 makes from a borrow-lend liquidation.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x2be9235..0x2be97a7 with the functions below it.

    python3 research/work-items/RE-010-node115-liquidation-trades/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-liquidation-trades/verify.py --write   # regenerate the rows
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
    "liquidation_plan_115", PACKET.parent / "RE-010-node115-liquidation-plan/verify.py")
planner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(planner)
scan, base, trading, text, words = planner.scan, planner.base, planner.trading, planner.text, planner.words
MAX, STATE, SYSTEM, SCALE, E8, NICHE = scan.MAX, scan.STATE, scan.SYSTEM, scan.SCALE, scan.E8, scan.NICHE

ROWS = ROOT / "src/exchange/tests/data/liquidation_trades.tsv"
RESULT = PACKET / "verification.json"
HEADER = "tokens\tpairs\tdebts\tsupplies\tseized\treserves\tnext_order\tresult\tnext_order_after"
BLOCK, MADE, NONE_MADE = 0x2BE9235, 0x2BE97A7, 0x2BE965C
VALUES, COLLECT, TRADE, RECORD, LOTS = 0x2D27720, 0x231D2E0, 0x2C80670, 0x449BD50, 0x434F580
GROW = 0x59621C0
SLOTS = {0x64E7978: GROW, 0x64E7F30: RECORD, 0x64E4EF0: LOTS, 0x64E71B8: trading.VALUE, 0x64E1890: 0x63EFE40, 0x64E7970: 0x3695880}
NEXT_ORDER = STATE + 0x38
USER, TIME = scan.address(0x77), bytes(range(0x61, 0x6D))
RECORD_SIZE, SIDE = 0x288, 0x128


class Rig(planner.Rig):
    trade_under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        if Rig.trade_under is None:
            Rig.trade_under = text.closure(image, (VALUES, COLLECT, TRADE, RECORD, LOTS, 0x2388BE0, 0x35BF460, 0x4556410, 0x231E050, GROW),
                                           {*self.slots, *self.calls, text.UNWIND})
        self.real |= Rig.trade_under

    def trades(self, case, layout):
        tokens, pairs, debts, supplies, seized, reserves, order = case
        memory = self.memory
        rows = {token: (base.pool(px=px, supply_index=index)[0], (0, 0, 0)) for token, (px, index) in reserves.items()}
        self.setup([row[:2] for row in tokens], {}, rows, layout % 2)
        self.place_meta(tokens, pairs)
        memory.write(NEXT_ORDER, 8, order)
        self.regs = [x.POISON] * 16
        self.regs[x.RSP] = frame = x.STACK_TOP - 0x1000 & ~15
        time = self.take(16)
        memory.put_bytes(time, TIME)
        for at, value in ((0x18, STATE), (0x28, base.RESERVES), (0x118, time), (0x1E8, NICHE + 1), (0x2E8, 0x555555555555555)):
            memory.write(frame + at, 8, value)
        self.regs[x.RBP] = frame + 0x3F0
        for at, entries in ((0x280, debts), (0x298, supplies)):
            data = self.take(16 * len(entries)) if entries else 8
            for index, row in enumerate(entries):
                memory.put_bytes(data + 16 * index, words(*row))
            memory.put_bytes(frame + at, words(len(entries), data, len(entries)))
        if seized is None:
            memory.put_bytes(frame + 0x490, words(NICHE + 1))
        else:
            entries = [words(token, 0x7777, shares) + struct.pack("<d", price) for token, (shares, price) in sorted(seized.items())]
            self.place(frame + 0x490, entries, 0x18, trading.BALANCE_NODE, layout // 2)
        memory.put_bytes(frame + 0x510, USER)
        kept, before = set(self.live), bytearray(memory.bytes_at(STATE, base.votes.STATE_SIZE))
        pc, limit = BLOCK, self.step_limit
        try:
            while pc not in (MADE, NONE_MADE):
                limit -= 1
                if limit < 0:
                    raise x.Halt("step limit")
                row = self.cache.get(pc)
                if row is None:
                    row = self.cache[pc] = x.decode(self.read_code, pc)
                self.seen.add(pc)
                pc = self.step(row)
        except x.Panicked as stop:
            return "panic:%s" % stop, "-"
        if self.regs[x.RSP] != frame:
            raise x.Halt("unbalanced stack")
        after = memory.read(NEXT_ORDER, 8)
        before[0x38:0x40] = words(after)
        if memory.bytes_at(STATE, base.votes.STATE_SIZE) != before:
            raise x.Halt("the state changed outside the order number")
        if pc == NONE_MADE:
            self.finish(kept)
            return "stopped", str(after)
        room, data, count = (memory.read(frame + 0x460 + 8 * word, 8) for word in range(3))
        self.finish(kept | ({data} if room else set()))
        return " ".join(self.record(memory.bytes_at(data + RECORD_SIZE * at, RECORD_SIZE)) for at in range(count)) or "-", str(after)

    def record(self, data):
        """Both sides are alike apart from the account: first the liquidator, then the account that is liquidated."""
        word = lambda at: int.from_bytes(data[at:at + 8], "little")  # noqa: E731
        for at, user in ((0, SYSTEM), (SIDE, USER)):
            fixed = [word(at + field) for field in (0, 0x18, 0x28, 0x38, 0xC0)]
            if fixed != [0, 0, 0, 2, NICHE] or data[at + 0x100:at + 0x115] != user + b"\0" or word(at + 0xF8) != word(0xF8):
                raise x.Halt("unexpected side of a trade")
        if data[0x278:0x285] != TIME + b"\1":
            raise x.Halt("unexpected time or direction")
        return ":".join(str(word(at)) for at in (0x258, 0x260, 0x250, 0x268, 0x270, 0xF8))


FLAT = ((8, 8, ()),) + tuple((2, 8, (at,)) for at in range(5))
DIRECT = tuple((at + 1, 0) for at in range(5))


def cases():
    def case(supplies=((1, 50 * E8),), debts=((0, 30 * E8),), seized=None, order=70, tokens=FLAT, pairs=DIRECT, px=10 ** 8, **special):
        reserves = {token: (100 if token == 0 else px, SCALE) for token in range(len(tokens))}
        reserves.update({int(name[1:]): row for name, row in special.items()})
        return tokens, pairs, debts, supplies, seized, {token: row for token, row in reserves.items() if row}, order

    def both(price, shares=50 * E8, token=1, **more):
        yield case(((token, shares),), seized={token: (shares, price)}, **more)

    # Which pair is used: the first that is listed and quoted in token 0. Its base token gives the size.
    listed = {"tokens": text.TOKENS, "pairs": text.PAIRS}
    for token in range(8):
        for amount in (0, 1, 10 ** 6, 10 ** 12 + 7):
            yield case(((token, amount),), **listed)
            yield from both(0.75, amount, token, **listed)
    yield case(tuple((token, 10 ** 10 + token) for token in range(8)), **listed)
    yield case((), seized={token: (10 ** 10 + token, 0.5 + token / 100) for token in range(8)}, **listed)
    for spots in ((), (9,), (1, 9), (0, 9), (9, 0)):  # a pair that does not exist matters only if it is reached
        for seized in (None, {1: (50 * E8, 0.9)}):
            yield case(tokens=(*FLAT[:1], (2, 8, spots), *FLAT[2:]), pairs=(*DIRECT[:1], (2, 3), *DIRECT[2:]), seized=seized)
    for seized in (None, {0: (E8, 0.9), 1: (E8, 0.8)}):  # token 0 is not traded even if it has a pair
        yield case(((0, E8), (1, E8)), tokens=((8, 8, (1,)), *FLAT[1:]), seized=seized)
    # One price factor for everything: the debts over the supplies.
    for supplies in ((), ((1, 1),), ((1, 50 * E8),), ((2, 7 * E8 + 1), (1, 3)), ((0, 5 * E8), (3, E8), (4, 2 * E8 + 99))):
        for debts in ((), ((0, 1),), ((0, 30 * E8),), ((2, 33), (0, 5)), ((4, 10 ** 12), (3, 1), (1, 7))):
            yield case(supplies, debts)
            yield case(supplies, debts, px=99999999)
    for amount in range(1, 12):  # values round: debts up, supplies down
        yield case(((1, 10 ** 6 * amount - 1),), ((2, amount),), px=10 ** 4 + 1)
        yield case(((1, amount),), ((2, amount),), px=33)
        yield case(((1, amount), (3, 10 ** 8)), ((2, 1), (4, 1), (5, amount)), px=10 ** 6 + 1)
    # A missing reserve, or a value out of range, on either side. Nothing is traded.
    for gone in (0, 1, 2):
        for more in ({}, {"t3": (MAX, SCALE)}):
            yield case(((1, 50 * E8), (2, E8), (3, E8)), **{"t%d" % gone: None}, **more)
            yield case(seized={1: (5 * E8, 0.9), 2: (E8, 0.8)}, **{"t%d" % gone: None}, **more)
    edge = 0x28F5C28F5C28F5C
    for value in (edge - 1, edge):
        yield case(((1, 50 * E8),), ((0, value),))
        yield case(((0, value), (1, 50 * E8)))
        yield case(((0, value), (1, 50 * E8)), ((0, value), (3, 3)))
    much = tuple((token, (edge - 1) * 100) for token in range(1, 6)) * 25
    yield case(((1, E8),), much, px=10 ** 6)  # the sums saturate
    yield case(much, px=10 ** 6)
    # The price of one supply.
    prices = [0.0, -0.0, -0.5, 1e-300, 1e-17, 2.0 ** -54, 2.0 ** -53, 1.5 * 2.0 ** -53, 0.01, 0.5, 0.505, 0.99, 1 - 2.0 ** -53, 1.0, 1 + 2.0 ** -52, 1.5,
              3.0, 1e10, 1e300, float("inf"), -float("inf"), float("nan")]
    for price in prices:
        for px in (0, 1, 2, 3, 99, 101, 10 ** 8, (1 << 53) + 1, 10 ** 18, 10 ** 18 + 10 ** 3, 1 << 63, MAX - 2048, MAX):
            yield from both(price, px=px)
    # The size: lots rounded down, and at most 10^18 over the price.
    for px in (1, 7, 10 ** 8, 10 ** 12 + 1):
        for cap in (10 ** 18 // px,):
            for lots in (0, 1, cap - 1, cap, cap + 1):
                if lots * 10 ** 6 + 999999 <= MAX:
                    yield from both(1.0, lots * 10 ** 6, px=px)
                    yield from both(1.0, lots * 10 ** 6 + 999999, px=px)
    whole = (*FLAT[:1], (8, 8, (0,)), *FLAT[2:])  # lots of one wei; 101 divides 10^18 + 1
    for px in (1, 101):
        for more in range(-1, 3):
            yield from both(1.0, 10 ** 18 // px + more, px=px, tokens=whole)
        yield from both(1.0, MAX, px=px, tokens=whole)
    # What is taken is converted from shares.
    for shares in (0, 1, 10 ** 6, 10 ** 9 + 7, MAX):
        for index in (0, 1, SCALE - 1, SCALE, SCALE + 1, 7 * SCALE // 5, 3 * SCALE, MAX):
            yield case(seized={1: (shares, 0.97), 2: (5 * E8, 0.9)}, t1=(12345678, index))
    yield case(seized={})
    # Each trade takes an order number, which saturates. A supply that cannot be traded takes none.
    several = {token: (E8 + token, 0.9) for token in (0, 1, 2, 3, 4, 5)}
    for order in (0, 1, MAX - 3, MAX - 1, MAX):
        yield case(tuple((token, E8) for token in (5, 0, 1, 3)), order=order)
        yield case(seized=several, order=order)
        yield case(seized=several, order=order, **listed)
    # Decimals, and tokens or pairs out of range.
    for decimals in ((8, 8), (0, 19), (0, 20), (8, 7)):
        for at in range(4):
            tokens = (*FLAT[:at], (*decimals, FLAT[at][2]), *FLAT[at + 1:])
            for seized in (None, {1: (50 * E8, 0.9), 2: (E8, 0.8)}):
                yield case(((1, 50 * E8), (2, E8)), tokens=tokens, seized=seized)
            yield case(((1, 50 * E8),), ((3, MAX), (2, E8)), tokens=tokens, t3=(MAX, SCALE))
    for seized in (None, {6: (E8, 0.9)}):
        yield case(((6, E8),), seized=seized, t6=(5, SCALE))
        yield case(((1, E8),), pairs=((6, 0),), seized=seized and {1: (E8, 0.9)})
    # Longer lists. More than 107 reserves do not fit the fixture's trees.
    for count in (2, 3, 4, 5, 8, 9, 20, 63, 64, 65, 106):
        tokens = ((8, 8, ()),) + tuple((at % 4, 8, (at,)) for at in range(count))
        pairs = tuple((at + 1, 0 if at % 7 else 3) for at in range(count))
        for seized in (None, {at: (10 ** 9 + at, at / 110) for at in range(1, count)}):
            yield case(tuple((at, 10 ** 9 + 13 * at) for at in range(count, 0, -1)), seized=seized, tokens=tokens, pairs=pairs)
    rng = random.Random(2790)
    for at in range(150):
        some = [token for token in range(8) if rng.random() < 0.6]
        rates = {"t%d" % token: (rng.randrange(1, 10 ** rng.randrange(1, 12)), SCALE + rng.randrange(SCALE)) for token in range(8)}
        amounts = [tuple((token, rng.randrange(10 ** rng.randrange(1, 14))) for token in rng.sample(some, rng.randrange(len(some) + 1)))
                   for _ in range(2)]
        seized = None if at % 2 else {token: (rng.randrange(10 ** rng.randrange(1, 15)), rng.random()) for token in some}
        yield case(*amounts, seized=seized, order=rng.randrange(MAX), **listed, **rates)


def joined(rows):
    return " ".join("%d:%d" % row for row in rows) or "-"


def rows(rig):
    for case in cases():
        tokens, pairs, debts, supplies, seized, reserves, order = case
        result = base.agree(rig.trades(case, layout) for layout in range(4))
        meta = " ".join("%d/%d/%s" % (size, wei, ",".join(map(str, spots))) for size, wei, spots in tokens)
        taken = "none" if seized is None else " ".join(
            "%d:%d/%x" % (token, shares, x.to_bits(price)) for token, (shares, price) in sorted(seized.items())) or "-"
        named = {token for token, _ in debts + supplies} | set(seized or {})
        yield "\t".join((meta, " ".join("%d/%d" % pair for pair in pairs) or "-", joined(debts), joined(supplies), taken,
                         " ".join("%d:%d/%d" % (token, *row) for token, row in sorted(reserves.items()) if token in named) or "-", str(order), *result))


CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x2D2783F + 1, 0x01, 0x00),  # the value of the debts is rounded up
    (0x2D279DA + 1, 0xC9, 0xC1),  # and that of the supplies is not
    (0x2BE926D + 1, 0x85, 0x84),  # a side without a value stops it
    (0x2BE927B + 1, 0x85, 0x84),
    (0x2BE9294, 0x74, 0x75),  # supplies without a value
    (0x2BE92DB + 2, 0x5E, 0x59),  # the part is a quotient
    (0x2BE950E + 4, 0x10, 0x08),  # the price from the plan
    (0x2BE95D5 + 3, 0x08, 0x00),  # the shares from the plan
    (0x2BE95D9 + 3, 0x78, 0x58),  # the index of the supply side
    (0x2BE95EA, 0x77, 0x73),  # the largest amount
    (0x2BE95F2 + 4, 0x7A, 0x7B),  # the scale of the index
    (0x2C80687 + 1, 0x84, 0x85),  # token 0
    (0x2C80707, 0x75, 0x74),  # the quote token of the pair
    (0x2C807CC + 3, 0xFF, 0xFE),  # the order number saturates
    (0x2C807E4 + 2, 0x58, 0x5C),  # one is taken from the part
    (0x2C80815 + 2, 0x58, 0x5C),  # and added again
    (0x2C8082B + 2, 0x5F, 0x5D),  # a price is not negative
    (0x2C80852, 0x7F, 0x7E),  # an infinite price
    (0x2C808AF + 3, 0x00, 0x01),  # the lowest price
    (0x2C809A4 + 1, 0x01, 0x00),  # the direction
    (0x449BD98 + 2, 0x00, 0x01),  # the largest value
    (0x449BDAD + 2, 0x42, 0x43),  # the smaller of the two sizes
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    if any(image.relative().get(slot) != target for slot, target in SLOTS.items()):
        raise x.EvidenceError("slot binding moved")
    rig = Rig(image)
    lines = list(rows(rig))
    table = HEADER + "\n" + "\n".join(lines) + "\n"
    controls = []
    for address, original, replacement in CONTROLS:
        if image.blob[image.offset(address)] != original:
            raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
        changed, stopped = None, None  # the first row that changes is enough
        try:
            found = zip(lines, rows(Rig(image, {address: replacement})))
            changed = next((at for at, (want, got) in enumerate(found) if want != got), None)
        except (x.Halt, x.EvidenceError, x.Panicked, ValueError, KeyError) as error:
            stopped = str(error).split(":")[0]
        if changed is None and not stopped:
            raise x.EvidenceError("control %#x has no effect" % address)
        controls.append({"va": hex(address), "from": original, "to": replacement, "first_row_changed": changed, "stopped": stopped})
    bodies = {}
    for start in (BLOCK, VALUES, COLLECT, TRADE, RECORD):
        end = MADE if start == BLOCK else image.exact_fde(start)[1]
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in rig.seen]}
    result = json.dumps({"target_sha256": x.SHA256, "bodies": bodies, "controls": controls, "rows": {str(ROWS.relative_to(ROOT)): {
        "count": len(lines), "sha256": hashlib.sha256(table.encode()).hexdigest()}}}, indent=1) + "\n"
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
