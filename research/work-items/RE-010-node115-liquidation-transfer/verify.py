#!/usr/bin/env python3
"""RE-010: interpret how node #115 moves the shares of a liquidated borrow-lend account to the backstop liquidator.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x3695880 from entry to return with the map code below it.

    python3 research/work-items/RE-010-node115-liquidation-transfer/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-liquidation-transfer/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import importlib.util
import itertools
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
    "liquidation_scan_115", PACKET.parent / "RE-010-node115-liquidation-scan/verify.py")
scan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scan)
base, trading, text, words = scan.base, scan.trading, scan.text, scan.words
MAX, STATE, SYSTEM, USERS = scan.MAX, scan.STATE, scan.SYSTEM, scan.USERS

ROWS = ROOT / "src/exchange/tests/data/liquidation_transfer.tsv"
RESULT = PACKET / "verification.json"
HEADER = "user\tpositions\tliquidator\tplan\tpositions_after\tliquidator_after"
TRANSFER, SLOT = 0x3695880, 0x64E7970
PLAN_NODE = (0x370, 0x378, 0, 0x50, 0x3D0, 0x3D8)
PLAN = text.OUT + 0x100
ORDERS = bytes(range(0x50))  # the part of the plan that is handed back
NEW_WINDOW = words(0, 0xF6401A) + bytes(4)  # the rate window of a new row, then padding
USER = scan.address(0x77)
DROPPED = 0x7777  # in words that a tag makes meaningless


class Rig(scan.Rig):
    under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        if Rig.under is None:
            Rig.under = text.closure(image, (TRANSFER,), {*self.slots, *self.calls, text.UNWIND})
        self.real |= Rig.under

    def position_rows(self, positions):
        return [words(token, *row) for token, row in sorted(positions.items())]

    def rows_of(self, at):
        rows, nodes = self.walk(at, trading.POSITION_NODE)
        return {int.from_bytes(key, "little"): struct.unpack("<4Q", self.memory.bytes_at(value, 0x20)) for value, key in rows}, nodes

    def transfer(self, case, layout):
        user, positions, liquidator, plan, others = case
        memory = self.memory
        users = {scan.address(n * 0x100 + 1): {n: (1, 2, 3, n)} for n in range(others)}
        users.update({key: rows for key, rows in ((user, positions), (SYSTEM, liquidator)) if rows is not None})
        self.prepare(scan.FLAT, users, {}, layout)
        self.place(PLAN + 0x50, [words(token) + sides(row) for token, row in sorted(plan.items())], 0x50, PLAN_NODE, layout // 2)
        memory.put_bytes(PLAN, ORDERS)
        memory.put_bytes(PLAN + 0x70, user)
        pool = {at for at in self.live if at in (self.pool, memory.read(self.pool + 8, 8))}
        fixed, before = self.placed(), memory.bytes_at(STATE, base.votes.STATE_SIZE)
        self.run(TRANSFER, {x.RDI: text.OUT, x.RSI: STATE + 0x670, x.RDX: PLAN})
        if memory.bytes_at(text.OUT, 0x50) != ORDERS:
            raise x.Halt("the orders were not handed back")
        after = memory.bytes_at(STATE, base.votes.STATE_SIZE)
        at = USERS - STATE
        if after[:at] != before[:at] or after[at + 0x20:] != before[at + 0x20:]:
            raise x.Halt("the state changed outside the accounts")
        rows, nodes = self.walk(USERS, base.USER_NODE, 20)
        found = {}
        for value, key in rows:
            found[key], more = self.rows_of(value)
            nodes |= more
            window = memory.bytes_at(value + 0x20, 0x18)
            if window != base.CARRIED if key in users else window[:0x14] != NEW_WINDOW:
                raise x.Halt("unexpected rate window")
        if [key for _, key in rows] != sorted({*users, user, SYSTEM}):
            raise x.Halt("unexpected accounts")
        if any(found[key] != users[key] for key in users if key not in (user, SYSTEM)):
            raise x.Halt("another account changed")
        if set(self.live) != nodes | pool | fixed:
            raise x.Halt("the plan or an old map was not freed, or a map was lost")
        return shown(found[user]), shown(found[SYSTEM])

    def placed(self):
        """Allocations of the state that belong to no account and not to the plan."""
        memory, mine = self.memory, set()
        rows, nodes = self.walk(USERS, base.USER_NODE, 20)
        mine |= nodes
        for value, _ in rows:
            mine |= self.rows_of(value)[1]
        mine |= self.walk(PLAN + 0x50, PLAN_NODE)[1] | {self.pool, memory.read(self.pool + 8, 8)}
        return set(self.live) - mine


def side(row):
    """None, or what is taken and what is kept: {tag, kept, taken}, where tag 2 is no change and tag 0 keeps nothing."""
    if row is None:
        return words(2, *(DROPPED,) * 4)
    taken, kept = row
    return words(kept is not None, *(kept or (DROPPED, DROPPED)), *taken)


def sides(row):
    return side(row[0]) + side(row[1])


def cases():
    held = {1: (10, 11, 12, 13), 3: (20, 21, 22, 23)}
    own = {1: (100, 200, 300, 400), 2: (500, 600, 700, 800)}

    def case(plan, positions=held, liquidator=own, user=USER, others=2):
        return user, positions, liquidator, plan, others

    all_of, part = ((5, 6), None), ((7, 8), (3, 4))
    yield case({})
    for borrow, supply in itertools.product((None, all_of, part), repeat=2):
        for token in (1, 2, 4):  # both hold it, only the liquidator does, nobody does
            yield case({token: (borrow, supply)})
        yield case({1: (borrow, supply), 5: (supply, borrow)}, liquidator=None)
        yield case({1: (borrow, supply)}, liquidator={})
        yield case({1: (borrow, supply)}, positions=None)
        yield case({1: (borrow, supply)}, user=SYSTEM, positions=None)
    yield case({1: (((0, 0), None), ((0, 0), (0, 0)))}, liquidator=None)
    yield case({1: (None, ((0, 0), None)), 2: (((0, 0), (0, 0)), None)}, liquidator={})
    # Each sum saturates on its own.
    for at in range(4):
        for more in (54, 55, 56, MAX):
            start = [1, 2, 3, 4]
            start[at] = MAX - 55
            add = [9, 9, 9, 9]
            add[at] = more
            yield case({7: (((add[0], add[1]), None), ((add[2], add[3]), (MAX, MAX)))}, liquidator={7: tuple(start)})
    for count in (1, 3, 4, 5, 8, 9, 20, 31, 32, 33, 34, 63, 64, 65, 66, 90):  # maps that grow, and rings that become trees
        plan = {2 * t: (part if t % 3 else None, all_of if t % 2 else part) for t in range(count)}
        yield case(plan)
        yield case(plan, liquidator=None, positions={t: (t, 1, 2, 3) for t in range(count)})
        yield case({count: (all_of, part)}, liquidator={2 * t: (t, 1, 2, 3) for t in range(count)})
    for others in (0, 1, 7, 8, 30, 31, 32, 33, 62, 63, 64, 65, 90):
        yield case({1: (part, all_of)}, others=others)
        yield case({1: (part, all_of)}, others=others, liquidator=None)
        yield case({1: (part, all_of)}, others=others, liquidator=None, positions=None)
    rng = random.Random(3695)
    for _ in range(60):
        def leg():
            return rng.randrange(10 ** rng.randrange(1, 19)), rng.randrange(10 ** rng.randrange(1, 19))

        plan = {t: tuple(rng.choice((None, (leg(), None), (leg(), leg()))) for _ in range(2)) for t in rng.sample(range(12), rng.randrange(8))}
        rows = [{t: leg() + leg() for t in rng.sample(range(12), rng.randrange(8))} for _ in range(2)]
        yield case(plan, *rows, others=rng.randrange(6))


def shown(rows):
    return "none" if rows is None else " ".join("%d:%s" % (key, "/".join(map(str, row))) for key, row in sorted(rows.items())) or "-"


def shown_side(row):
    return "-" if row is None else "/".join(map(str, row[0] + (row[1] or ())))


def rows(rig):
    for case in cases():
        user, positions, liquidator, plan, _ = case
        result = base.agree(rig.transfer(case, layout) for layout in range(4))
        planned = " ".join("%d:%s,%s" % (token, *map(shown_side, row)) for token, row in sorted(plan.items())) or "-"
        yield "\t".join((scan.short(user), shown(positions), shown(liquidator), planned, *result))


CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x3695908 + 7, 0xBB, 0xBA),  # the liquidator's address
    (0x3695A66 + 3, 0x02, 0x01),  # which tag leaves the borrow side alone, in a ring
    (0x3695AFD + 3, 0x02, 0x01),  # and in a tree
    (0x3695B4B + 4, 0x20, 0x18),  # the first word taken goes to the first word of the borrow side
    (0x3695B60 + 4, 0x18, 0x20),  # the second to the second
    (0x3695B6F + 3, 0x01, 0x00),  # which tag keeps a borrow side
    (0x3695BA2 + 3, 0x02, 0x00),  # which tags leave the supply side alone
    (0x3695BCE + 4, 0x10, 0x08),  # the same for the supply side
    (0x3695BE4 + 4, 0x08, 0x10),
    (0x3695BF3 + 3, 0x01, 0x00),
    (0x3695C20 + 3, 0x10, 0x00),  # what is kept of the supply goes to the supply side
    (0x3695C44 + 2, 0x42, 0x43),  # the four sums saturate
    (0x3695C6B + 2, 0x42, 0x43),
    (0x3695CA0 + 2, 0x42, 0x43),
    (0x3695CC7 + 2, 0x42, 0x43),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    if image.relative().get(SLOT) != TRANSFER:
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
    start, end = image.exact_fde(TRANSFER)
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
