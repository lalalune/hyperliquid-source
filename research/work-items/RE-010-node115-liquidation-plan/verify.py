#!/usr/bin/env python3
"""RE-010: interpret how node #115 plans the liquidation of a borrow-lend account.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x36961e0 from entry to return with the account value,
conversions, sort and map code below it.

    python3 research/work-items/RE-010-node115-liquidation-plan/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-liquidation-plan/verify.py --write   # regenerate the rows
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
    "liquidation_transfer_115", PACKET.parent / "RE-010-node115-liquidation-transfer/verify.py")
transfer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(transfer)
scan, base, trading, text, words = transfer.scan, transfer.base, transfer.trading, transfer.text, transfer.words
MAX, STATE, SYSTEM, SCALE, E8, NICHE = scan.MAX, scan.STATE, scan.SYSTEM, scan.SCALE, scan.E8, scan.NICHE

ROWS = ROOT / "src/exchange/tests/data/liquidation_plan.tsv"
RESULT = PACKET / "verification.json"
HEADER = "enabled\tplanned\tuser\ttokens\tpositions\tliquidator\tbalances\tcaps\treserves\tresult\tdebts\tsupplies\tseized\tsplit"
PLANNER, SLOT = 0x36961E0, 0x64E7960
HASH, PROBE = 0x47172C0, 0x3ED2A10  # hooks: the hash and the table probe of the map of caps
CAPS, BALANCES, SPOT = STATE + 0x680, trading.BALANCES, STATE + 0x80
USER, USER_AT = scan.address(0x77), text.OUT + 0x200


class Rig(transfer.Rig):
    plan_under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.calls.update({HASH: lambda m: None, PROBE: self.probe})
        if Rig.plan_under is None:
            Rig.plan_under = text.closure(image, (PLANNER,), {*self.slots, *self.calls, text.UNWIND})
        self.real = (self.real | Rig.plan_under) - {HASH, PROBE}

    def probe(self, m):
        """Where the key at rdx is in the entries of the map at rdi."""
        memory, key = m.memory, m.memory.read(m.regs[x.RDX], 8)
        entries, count = (memory.read(m.regs[x.RDI] + at, 8) for at in (8, 0x10))
        found = [at for at in range(count) if memory.read(entries + 0x30 * at + 0x28, 8) == key]
        m.regs[x.RAX], m.regs[x.RDX], m.keep_rdx = len(found), (found or [0])[0], True

    def plan(self, case, layout):
        enabled, planned, user, tokens, users, balances, caps, reserves = case
        memory = self.memory
        self.prepare(tokens, users, reserves, layout)
        if balances is None:
            memory.put_bytes(BALANCES, words(8, 8, 0))
        else:
            rows = [words(key, total, 0x5555, 0x6666) for key, total in sorted(balances.items())]
            self.place(base.OWN, rows, 0x18, trading.BALANCE_NODE, layout % 2)
            entry = self.take(0x70)
            memory.put_bytes(entry, memory.bytes_at(base.OWN, 0x20) + bytes(0x38) + SYSTEM)
            memory.put_bytes(BALANCES, words(1, entry, 1))
        entries = self.take(0x30 * len(caps) + 1)
        for at, (key, cap) in enumerate(caps.items()):
            memory.put_bytes(entries + 0x30 * at, words(cap is not None, 0 if cap is None else cap, 0x7777, 0x7777, 0x1234, key))
        memory.put_bytes(CAPS, words(8, entries, len(caps)))
        memory.write(scan.ENABLED, 1, enabled)
        memory.put_bytes(USER_AT, user)
        kept, before = set(self.live), memory.bytes_at(STATE, base.votes.STATE_SIZE)
        try:
            self.run(PLANNER, {x.RDI: text.OUT, x.RSI: STATE + 0x670, x.RDX: USER_AT, x.RCX: planned, x.R8: SPOT})
        except x.Panicked as stop:
            return "panic:%s" % stop, "-", "-", "-", "-"
        if memory.bytes_at(STATE, base.votes.STATE_SIZE) != before:
            raise x.Halt("the state changed")
        if memory.read(text.OUT, 8) == NICHE:
            self.finish(kept)
            return str(memory.read(text.OUT + 8, 1)), "-", "-", "-", "-"
        return self.result(kept, user, planned)

    def result(self, kept, user, planned):
        memory, lists = self.memory, []
        for at in (text.OUT, text.OUT + 0x18):
            room, pointer, count = (memory.read(at + 8 * word, 8) for word in range(3))
            kept = kept | ({pointer} if room else set())
            lists.append(" ".join("%d:%d" % (memory.read(pointer + 16 * n, 8), memory.read(pointer + 16 * n + 8, 8))
                                  for n in range(count)) or "-")
        seized = "none"
        if memory.read(text.OUT + 0x30, 8) != NICHE + 1:
            rows, nodes = self.walk(text.OUT + 0x30, trading.BALANCE_NODE)
            kept = kept | nodes
            seized = " ".join("%d:%d/%d/%x" % (int.from_bytes(key, "little"), *(memory.read(at + 8 * n, 8) for n in range(3)))
                              for at, key in rows) or "-"
        rows, nodes = self.walk(text.OUT + 0x50, transfer.PLAN_NODE)
        self.finish(kept | nodes)
        split = " ".join("%d:%s,%s" % (int.from_bytes(key, "little"), self.side(at), self.side(at + 0x28)) for at, key in rows)
        if memory.bytes_at(text.OUT + 0x70, 20) != user or memory.read(text.OUT + 0x84, 1) != planned:
            raise x.Halt("the plan has another account or flag")
        return "ok", *lists, seized, split or "-"

    def side(self, at):
        """As in the transfer's rows: what is taken, then what is kept, if anything."""
        tag, *legs = (self.memory.read(at + 8 * word, 8) for word in range(5))
        if tag == 2:
            return "-"
        return "/".join(map(str, legs[2:] + (legs[:2] if tag else [])))


def cases():
    def case(positions, planned=1, liquidator=None, balances=None, caps={}, tokens=scan.FLAT, user=USER, enabled=1, others=2, **special):
        users = {scan.address(n * 0x100 + 1): {n: (1, 2, 3, n)} for n in range(others)}
        users.update({key: rows for key, rows in ((user, positions), (SYSTEM, liquidator)) if rows is not None})
        return enabled, planned, user, tokens, users, balances, caps, scan.rates(**special)

    def held(**rows):
        """Shares by token; each carried word is different from its shares."""
        return {int(name[1:]): (row[0] * 7 // 8, row[0], row[1] * 9 // 11, row[1]) for name, row in rows.items()}

    plain = held(t0=(100 * E8, 0), t1=(0, 130 * E8), t2=(0, 20 * E8))
    mixed = held(t0=(60 * E8, 3 * E8), t1=(5 * E8, 90 * E8), t2=(7 * E8 + 3, 20 * E8 + 1), t3=(0, 30 * E8 + 5), t4=(11 * E8, 9 * E8), t5=(0, 1))
    # The checks before any amounts, in order.
    for planned in (0, 1):
        for enabled in (0, 1):
            for user in (USER, SYSTEM):
                for positions in (None, {}, plain):
                    yield case(positions, planned, user=user, enabled=enabled)
        for others in (0, 1, 8, 9, 40):
            yield case(plain, planned, others=others)
            yield case(None, planned, others=others)
    # Everything is taken without amounts, apart from what has no LTV.
    for positions in (mixed, {t: (t, 0, 5, 0) for t in range(6)}, {t: (0, 5, 0, t) for t in range(6)}, {1: (0, 0, 0, 0), 4: (0, 0, 0, 0)}):
        for planned in (0, 1):
            yield case(positions, planned)
            yield case(positions, planned, t1=(SCALE // 2, 100, SCALE + 7, SCALE // 3), t2=(SCALE, 99, 3 * SCALE, 7 * SCALE))
    for at in range(6):  # a reserve that is missing, for a token held or not
        for planned in (0, 1):
            yield case(mixed, planned, **{"t%d" % at: None})
            yield case(plain, planned, **{"t%d" % at: None})
    # The least debt, and debts up to more than everything.
    for debt in (1, 999999, 10 ** 6, 10 ** 6 + 1, E8, 50 * E8, 149 * E8, 150 * E8, 151 * E8, 10 ** 13):
        yield case(held(t0=(debt, 0), t1=(0, 130 * E8), t2=(0, 20 * E8)))
        yield case(held(t0=(debt, 0)))  # nothing to seize
        yield case(held(t0=(debt // 2, 0), t3=(debt - debt // 2, 0), t1=(0, 130 * E8)))
        yield case(held(t0=(debt, 0), t4=(0, 130 * E8)))  # nothing that has an LTV
    # The haircut by LTV.
    for ltv in (0, 1, SCALE // 5, SCALE // 2 - 1, SCALE // 2, SCALE // 2 + 1, 4 * SCALE // 5, 97 * SCALE // 100, SCALE - 3, SCALE - 1, SCALE,
                SCALE + 1, 3 * SCALE):
        for supply in (4, 5, 10 ** 6, 130 * E8 + 7):
            yield case(held(t0=(100 * E8, 0), t1=(0, supply)), t1=(ltv, 100, SCALE, SCALE))
            yield case(held(t0=(100 * E8, 0), t1=(0, supply)), caps={1: 100 * E8}, t1=(ltv, 100, SCALE, SCALE))
    # Debt next to 0.995 of the supply: at this haircut the proceeds are `part` millionths of it, less one.
    for part in range(994998, 995005):
        distance = (10 ** 6 - part) * 10 ** 8 * 100 // 99
        yield case(held(t0=(11 * 10 ** 5, 0), t1=(0, 5 * 10 ** 6)), t1=(SCALE - 3 * distance, 100, SCALE, SCALE))
    # A cap above what the liquidator would own lowers the haircut, down to 0.01.
    after = 26 * E8  # a fifth of the supply
    for cap in (None, 0, 1, after - 1, after, after + 1, after + E8, 2 * after, 3 * after, 10 * after, 20 * after, 1000 * after, MAX):
        for more in ({}, {2: 5}, {7: 8, 9: None}):
            yield case(plain, caps={1: cap, **more})
            yield case(plain, caps={**more, 1: cap})
        yield case(plain, caps={1: cap}, balances={1: 13 * E8 + 1, 2: 5})
        yield case(plain, caps={1: cap}, liquidator={1: (9, 8, 7, 13 * E8 + 1)})
        yield case(plain, caps={1: cap}, liquidator={1: (9, 8, 7, 5 * E8), 4: (1, 2, 3, 4)}, balances={1: 9 * E8})
        yield case(plain, caps={1: cap, 2: 2 * E8}, balances={0: 3, 1: 0}, liquidator={2: (0, 0, 0, 1)}, t1=(SCALE // 2, 93, SCALE, 5 * SCALE // 4))
        yield case(plain, caps={2: cap, 1: cap}, t2=(98 * SCALE // 100, 101, SCALE, SCALE + 1))
    for own in (1, MAX // 2, MAX - after, MAX - after + 1, MAX):  # what the liquidator has saturates, or has no value
        for px in (1, 100):
            yield case(plain, caps={1: MAX}, balances={1: own}, t1=(SCALE // 2, px, SCALE, SCALE))
            yield case(plain, caps={1: MAX}, balances={1: MAX}, liquidator={1: (0, 0, 0, own)}, t1=(SCALE // 2, px, SCALE, SCALE))
            yield case(plain, liquidator={1: (0, 0, 0, own)}, t1=(SCALE // 2, px, SCALE, 2 * SCALE))
    # How the proceeds are split: by value, the largest debt last with what is left. Equal debts keep their order.
    yield case({t: (3, n * E8, 0, 0) for t, n in ((0, 5), (2, 3), (3, 5), (4, 3), (5, 4))} | held(t1=(0, 25 * E8)))
    yield case({t: (3, n * E8 + 1, 0, 0) for t, n in ((0, 5), (2, 3), (3, 2), (4, 3), (5, 1))} | held(t1=(0, 7 * E8)))
    for small in (1, 2, 3, 100, 3000):  # debts too small for a share of the proceeds
        yield case(held(t0=(E8, 0), t4=(small, 0), t5=(small, 0), t1=(0, 13 * E8 // 10)))
        yield case(held(t0=(E8, 0), t4=(small, 0), t1=(0, 10 ** 7)))
    rng = random.Random(43756)
    # The sort changes at 21 rows, and rings become trees around 64. More than 107 rows do not fit the fixture's trees.
    for owed, supplied in ((2, 3), (19, 4), (20, 5), (21, 5), (22, 5), (40, 40), (70, 30), (30, 70), (1, 63), (1, 64), (1, 65), (1, 66)):
        count = owed + supplied
        debts = {t: (rng.randrange(1, 14) * 10 ** 7, n) for n, t in enumerate(rng.sample(range(count), owed))}
        supply = sum(debt for debt, _ in debts.values()) * 13 // 10 // supplied
        positions = {t: (debts[t][1], debts[t][0], 0, 0) if t in debts else (0, 0, 5, supply + t) for t in range(count)}
        more = {"t%d" % t: (None if t in debts else SCALE // 2, 100, SCALE, SCALE) for t in range(count)}
        for planned in (0, 1):
            yield case(positions, planned, tokens=((8, 8),) * count, others=0, **more)
        if supplied > 60:  # no haircut, so the debts taken exceed 0.995 of the supplies
            yield case(positions, tokens=((8, 8),) * count, others=0, **{t: (row[0] and SCALE, *row[1:]) for t, row in more.items()})
    for more in range(-4, 5):  # the largest repayment: with whole parts, the proceeds are one less than the supply taken
        taken = MAX // 10000 + more
        yield case(held(t0=(10 ** 17, 0), t1=(0, 10 ** 11)), t1=(SCALE, 100, SCALE, taken * 5000))
        yield case(held(t0=(10 ** 17, 0), t1=(0, 10 ** 11)), t1=(SCALE - 2 * 10 ** 12, 100, SCALE, taken * 5000))
    # Conversions: prices, decimals and indexes.
    for index in (0, 1, SCALE - 1, SCALE + 1, 3 * SCALE, MAX):
        for px in (1, 100, 10 ** 7):
            yield case(held(t0=(60 * E8, 0), t3=(40 * E8, 0), t1=(0, 130 * E8)), t3=(None, px, index, SCALE))
            yield case(held(t0=(60 * E8, 0), t3=(40 * E8, 0), t1=(0, 130 * E8)), t1=(SCALE // 2, px, SCALE, index))
    for at in range(4):
        for px in (0, MAX):
            yield case(mixed, **{"t%d" % at: ((None, SCALE // 2, 4 * SCALE // 5, SCALE // 4)[at], px, SCALE, SCALE)})
    for decimals in scan.BAD:
        for at in range(5):
            for planned in (0, 1):
                yield case(plain if at == 4 else mixed, planned, tokens=(*scan.FLAT[:at], decimals, *scan.FLAT[at + 1:]))
    for word in (0, 1, E8, MAX):  # the carried words
        yield case({0: (word, 100 * E8, 0, 0), 1: (5, 0, word, 130 * E8)})
        yield case({0: (word, 10 ** 6, 0, 0), 1: (5, 0, word, 1300001)})
        yield case({0: (word, 10 ** 6, 0, 0), 1: (5, 0, word, 1300001)}, 0)
    for shares in (MAX, MAX // 100, 10 ** 17):
        for planned in (0, 1):
            yield case(held(t0=(100 * E8, 0), t1=(0, shares)), planned)
            yield case(held(t0=(shares, 0), t1=(0, 130 * E8)), planned)
            yield case(held(t0=(100 * E8, 0), t1=(0, shares)), planned, t1=(SCALE // 2, 1, SCALE, 2 * SCALE))
            yield case(held(t0=(shares, 0), t1=(0, 130 * E8)), planned, t0=(None, 1, 2 * SCALE, SCALE))
    rng = random.Random(36961)
    for at in range(260):
        tokens = scan.FLAT if at % 2 else scan.TOKENS
        rates = {}
        for t in range(6):
            size, wei = tokens[t]
            px = 100 * 10 ** (wei - size) * rng.randrange(1, 50) // rng.randrange(1, 50) + 1
            rates["t%d" % t] = (rng.choice((None, rng.randrange(SCALE + 1), 98 * SCALE // 100)), px, SCALE + rng.randrange(SCALE),
                                SCALE + rng.randrange(SCALE))

        def leg(most):
            shares = rng.randrange(10 ** rng.randrange(6, most))
            return rng.randrange(shares + 1), shares

        positions = {t: rng.choice(((0, 0), leg(11))) + rng.choice(((0, 0), leg(13))) for t in range(6) if rng.random() < 0.8}
        liquidator = {t: leg(12) + leg(12) for t in range(6) if rng.random() < 0.4}
        yield case(positions, int(at % 5 > 0), rng.choice((None, liquidator)),
                   rng.choice((None, {t: rng.randrange(10 ** 11) for t in range(6) if rng.random() < 0.5})),
                   {t: rng.choice((None, rng.randrange(10 ** rng.randrange(8, 14)))) for t in rng.sample(range(6), rng.randrange(6))},
                   tokens, others=0, **rates)


def rows(rig):
    for case in cases():
        enabled, planned, user, tokens, users, balances, caps, reserves = case
        result = base.agree(rig.plan(case, layout) for layout in range(4))
        owned = users.get(user), users.get(SYSTEM)
        total = "none" if balances is None else " ".join("%d:%d" % row for row in sorted(balances.items())) or "-"
        limits = " ".join("%d:%s" % (key, "-" if cap is None else cap) for key, cap in sorted(caps.items())) or "-"
        yield "\t".join((str(enabled), str(planned), scan.short(user), scan.packed(tokens), *map(transfer.shown, owned), total, limits,
                         scan.used(reserves, *(held or {} for held in owned)), *result))


CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x3696351 + 3, 0x0B, 0x0C),  # the liquidator itself
    (0x369640C + 3, 0x0F, 0x0E),  # an account without a row
    (0x3696506 + 1, 0x82, 0x86),  # the least debt is enough
    (0x369732D + 1, 0x84, 0x85),  # only supplies that are not empty are valued
    (0x36974AB + 2, 0x59, 0x58),  # a part of the carried word is taken
    (0x3697538 + 2, 0x59, 0x58),  # and of the shares
    (0x369772E + 1, 0x01, 0x29),  # what the liquidator has supplied counts towards the cap
    (0x36977AB + 1, 0x01, 0x29),  # and what is taken
    (0x36977C3 + 1, 0x01, 0x00),  # their value is rounded up
    (0x3697848, 0x76, 0x77),  # the weight below and above an LTV of one half
    (0x36978CD + 4, 0xD5, 0xD4),  # the factor 0.99
    (0x3697910 + 2, 0x95, 0x94),  # the haircut is rounded up
    (0x3697931 + 1, 0x82, 0x83),  # a haircut below 0.01 is not lowered
    (0x369794D, 0x73, 0x76),  # only a value below the cap lowers it
    (0x36979B4 + 2, 0x47, 0x46),  # but not below 0.01
    (0x3697A56 + 3, 0xFF, 0xFE),  # one less than the value of each supply
    (0x3698144 + 1, 0x01, 0x00),  # the value of a debt is rounded up
    (0x36981DC + 5, 0x00, 0x01),  # the last debt gets what is left
    (0x437572F, 0x76, 0x73),  # debts in ascending order
    (0x369835C + 3, 0x64, 0x63),  # the conversion to wei
    (0x3698356 + 1, 0x87, 0x83),  # the largest repayment is converted
    (0x36983C6 + 2, 0x43, 0x42),  # not more shares than the debt has
    (0x3698419 + 2, 0x95, 0x94),  # the carried word is rounded up
    (0x3698B29 + 2, 0x59, 0x58),  # the factor 0.995
    (0x3698B91 + 1, 0x8E, 0x8C),  # exactly that much is accepted
    (0x3696844 + 1, 0x84, 0x85),  # a supply without an LTV is kept
    (0x3696CEC + 2, 0x95, 0x94),  # whether something is kept
    (0x3696ED1 + 2, 0x45, 0x44),  # the side of the position
    (0x3696F63 + 2, 0x45, 0x44),  # the list for the orders
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    if image.relative().get(SLOT) != PLANNER:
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
    start, end = image.exact_fde(PLANNER)
    offset = image.offset(start)
    body = [row.va for row in x.decode_range(image, start, end)]
    missed = [hex(va) for va in body if va not in rig.seen]
    result = json.dumps({"target_sha256": x.SHA256, "body": {
        "start": hex(start), "end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
        "instructions": len(body), "not_executed": missed}, "controls": controls, "rows": {str(ROWS.relative_to(ROOT)): {
            "count": len(lines), "sha256": hashlib.sha256(table.encode()).hexdigest()}}}, indent=1, sort_keys=True) + "\n"
    if write:
        ROWS.write_text(table)
        RESULT.write_text(result)
    elif RESULT.read_text() != result or ROWS.read_text() != table:
        raise x.EvidenceError("stored rows or result differ")
    print("%s: %d rows" % (ROWS.relative_to(ROOT), len(lines)))
    print("%#x: %d/%d instructions interpreted" % (start, len(body) - len(missed), len(body)))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
