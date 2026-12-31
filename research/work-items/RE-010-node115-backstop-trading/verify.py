#!/usr/bin/env python3
"""RE-010: interpret how node #115 decides what the backstop liquidator withdraws, sells and buys.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x2a8be00 from entry to return, with the position
values 0x3699410, the conversion 0x434f790 and the map code below them. The withdrawal 0x2a890d0 and the order
0x2c75420 are hooks.

    python3 research/work-items/RE-010-node115-backstop-trading/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-backstop-trading/verify.py --write   # regenerate the rows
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
    "backstop_order_115", PACKET.parent / "RE-010-node115-backstop-order/verify.py")
orders = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(orders)
votes, text, words, MAX, STATE = orders.votes, orders.text, orders.words, orders.MAX, orders.STATE
upsert, SYSTEM = text.upsert, orders.sizes.SYSTEM

ROWS = ROOT / "src/exchange/tests/data/backstop_trading.tsv"
RESULT = PACKET / "verification.json"
HEADER = "enabled\ttokens\tpositions\treserves\tbalances\trefused\tresult\tactions"

TRADE, POSITIONS, TO_WEI, VALUE = 0x2A8BE00, 0x3699410, 0x3693570, 0x434F790
WITHDRAW, ORDER = 0x2A890D0, 0x2C75420  # hooks
REPORT, COMPARE, GROW_ROWS, RESIZE = 0x4524E40, 0x64DFB50, 0x43BBF00, 0x635A7A0
SLOTS = {0x64E71B0: POSITIONS, 0x64E6D28: TO_WEI, 0x64E71B8: VALUE, 0x64E4EA8: REPORT, 0x64E8D18: GROW_ROWS, 0x64DF588: RESIZE}
# Shared empty defaults used for an account without a row, with the flags that they are built.
STATICS = {0x64FD9A8: 0, 0x64FD958: 0, 0x64FD960: 8, 0x64FD968: 0, 0x64FD970: 0,
           0x64FB8E8: 0, 0x64FB8B0: 0, 0x64FB8B8: 8, 0x64FB8C0: 0, 0x64FB8C8: 0}
POSITION_NODE, BALANCE_NODE = (0x160, 0x168, 0, 0x20, 0x1C0, 0x1C8), (0, 8, 0x60, 0x18, 0x168, 0x170)
USERS, BALANCES, RESERVES, ENABLED = STATE + 0x6F8, STATE + 0x3F0, STATE + 0x6C8, STATE + 0x7BC
E8, SCALE, INTERVAL, MOVED = 10 ** 8, 10 ** 14, 3.0, 1000


class Rig(orders.Rig):
    inner = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        mark = x.MARK_BASE + 0x800
        self.memory.statics[COMPARE] = mark
        self.slots.update({mark: self.compare, REPORT: self.report, GROW_ROWS: self.grow, RESIZE: self.resize})
        self.calls.update({WITHDRAW: self.withdraw, ORDER: self.trade})
        if Rig.inner is None:
            Rig.inner = text.closure(image, (TRADE, POSITIONS, TO_WEI, VALUE), {*self.slots, *self.calls, text.UNWIND})
        self.real = Rig.inner
        self.step_limit = 2000000

    def begin(self):
        super().begin()
        self.memory.reset()  # the largest maps need more than the usual arena

    def take(self, size):
        at, self.arena = self.arena, self.arena + (size + 31 & ~15)
        if self.arena > x.HEAP_BASE + x.HEAP_SIZE:
            raise x.Halt("hook arena exhausted")
        self.live[at] = size
        return at

    def compare(self, m):
        left, right = (m.memory.bytes_at(m.regs[r], m.regs[x.RDX]) for r in (x.RDI, x.RSI))
        m.regs[x.RAX] = ((left > right) - (left < right)) & 0xFFFFFFFF

    def resize(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        at, kept = self.take(size), self.live.pop(old)
        m.memory.copy(at, old, min(size, kept))
        m.regs[x.RAX] = at

    def report(self, m):
        self.reports += 1

    def withdraw(self, m):
        if m.regs[x.RDI] != self.context or m.regs[x.RDX]:  # an amount would be given here
            raise x.Halt("unexpected withdrawal")
        token = m.regs[x.RSI]
        self.actions.append("w%d" % token)
        m.regs[x.RAX] = 0xABCD00 | (self.refused[1] if self.refused and self.refused[0] == token else 0x11)
        if token in self.balance_at:
            at = self.balance_at[token]
            m.memory.write(at, 8, min(MAX, m.memory.read(at, 8) + MOVED + token))

    def trade(self, m):
        if m.regs[x.RDI] != STATE or self.xmm[0] & MAX != x.to_bits(INTERVAL):
            raise x.Halt("unexpected order")
        self.actions.append("%s%d:%d" % ("bs"[m.regs[x.RDX] & 0xFF], m.regs[x.RSI], m.regs[x.RCX]))

    def users(self, at, value, size, key_at, layout):
        """Another account and perhaps the liquidator, as a tree of one leaf or a ring."""
        memory = self.memory
        rows = [(bytes([0xAA] * 20), words(1, 8, 0, 0) + bytes(size - 0x20))] + [(SYSTEM, value)] * (value is not None)
        if layout:
            self.ring(at, [key + bytes(4) + data for key, data in rows], 24 + size, 3, 2)
            return
        node = self.take(key_at + 0xE0)
        for index, (key, data) in enumerate(rows):
            memory.put_bytes(node + 8 + size * index, data)
            memory.put_bytes(node + key_at + 20 * index, key)
        memory.write(node + 0x34E, 2, len(rows))
        memory.put_bytes(at, words(upsert.NICHE, node, 0, len(rows)))

    def place(self, at, rows, size, node, layout):
        if layout:
            self.ring(at, rows, 8 + size, len(rows) + 1, len(rows) // 2 + 1)
        else:
            self.tree(at, rows, node)

    def decide(self, case, layout):
        enabled, tokens, positions, reserves, balances, self.refused = case
        self.begin()
        self.take(0x1000)
        memory, self.actions, self.reports, self.balance_at = self.memory, [], 0, {}
        memory.statics.update(STATICS)
        self.place_meta([(size, wei, ()) for size, wei in tokens], text.PAIRS)
        memory.write(ENABLED, 1, enabled)
        rows = []
        for key, (px, pool, borrow, supply) in sorted(reserves.items()):
            data = bytearray(upsert.neighbour(key))
            for at, value in ((0x10, px), (0x18, pool), (0x58, borrow), (0x78, supply)):
                data[at:at + 8] = words(value)
            rows.append(words(key) + bytes(data))
        self.place(RESERVES, rows, 0xB0, upsert.RESERVE_NODE, layout)
        if positions is None:
            self.users(USERS, None, 0x38, 0x270, layout)
        else:
            # The first and third words of a position are carried, not read.
            rows = [words(key, 0x7777, borrow, 0x7777, supply) for key, (borrow, supply) in sorted(positions.items())]
            self.place(OWN, rows, 0x20, POSITION_NODE, layout)
            self.users(USERS, memory.bytes_at(OWN, 0x20) + bytes(0x18), 0x38, 0x270, layout)
        if balances is None:
            memory.put_bytes(BALANCES, words(8, 8, 0))
        else:
            rows = [words(key, total, 0x5555, 0x6666) for key, total in sorted(balances.items())]
            self.place(OWN, rows, 0x18, BALANCE_NODE, layout)
            entry = self.take(0x70)
            memory.put_bytes(entry, memory.bytes_at(OWN, 0x20) + bytes(0x38) + SYSTEM)
            memory.put_bytes(BALANCES, words(1, entry, 1))
            self.balance_at = self.totals(rows)
        self.context = text.OUT
        memory.put_bytes(self.context, words(STATE) + SYSTEM)
        kept = set(self.live)
        self.xmm[0] = x.to_bits(INTERVAL)
        before = memory.bytes_at(STATE, votes.STATE_SIZE)
        try:
            result = self.run(TRADE, {x.RDI: self.context}) & 0xFF
        except x.Panicked as stop:
            return "panic:%s" % stop, " ".join(self.actions) or "-", self.reports
        self.finish(kept)
        if memory.bytes_at(STATE, votes.STATE_SIZE) != before:
            raise x.Halt("the state changed")
        return str(result), " ".join(self.actions) or "-", self.reports

    def totals(self, rows):
        """Where the total of each balance is stored."""
        memory, found = self.memory, {}
        first, pointer, third, _ = (memory.read(OWN + 8 * word, 8) for word in range(4))
        if first != upsert.NICHE:
            return {struct.unpack_from("<Q", row)[0]: pointer + (third + at) % first * 0x20 + 8 for at, row in enumerate(rows)}

        def walk(node, height):
            for at in range(memory.read(node + 0x16A, 2)):
                found[memory.read(node + 8 + 8 * at, 8)] = node + 0x60 + 0x18 * at
            for edge in range(memory.read(node + 0x16A, 2) + 1 if height else 0):
                walk(memory.read(node + 0x170 + 8 * edge, 8), height - 1)

        if pointer:
            walk(pointer, third)
        return found


OWN = text.VOTE  # where an inner map is built before it is copied into its row

DECIMALS = ((8, 8), (0, 5), (2, 8), (1, 4), (3, 9), (4, 10))
RESERVE = (100000, 10 ** 15, SCALE, SCALE)


def cases():
    def case(positions, reserves=None, balances=None, refused=None, enabled=1, tokens=DECIMALS):
        rows = {token: RESERVE for token in range(6)}
        rows.update(reserves or {})
        return enabled, tokens, positions, {k: v for k, v in rows.items() if v}, balances, refused

    e = E8
    owes = {0: (0, 1000 * e), 1: (3 * e, 0), 2: (0, 7 * e), 4: (5 * e, 2 * e), 5: (0, 9 * e)}
    yield case(None)
    yield case({})
    yield case({}, balances={0: e, 2: e})
    for enabled in (0, 1, 2, 255):
        yield case(owes, enabled=enabled)
    # Which side each token is on, with and without token 0 and spot balances.
    for usdc, one, two in itertools.product(((0, 0), (0, 10 ** 14), (10 ** 14, 0), (5, 10 ** 14), None), repeat=3):
        positions = {token: row for token, row in enumerate((usdc, one, two)) if row}
        yield case(positions)
        yield case(positions, balances={0: 5 * e, 1: 70 * e, 2: 10 ** 14 + 1})
    # Around the point where token 0 covers what is needed. 3 * 10^8 of token 0 and 3 * 10^14 of token 2 are worth the same.
    for px in (99999, 100000, 100001):
        for extra in range(-2, 3):
            for pool in (3 * 10 ** 8 + extra, 10 ** 15):
                yield case({0: (0, 3 * 10 ** 8 + extra), 2: (3 * 10 ** 14, 0), 5: (0, e)}, {0: (px, pool, SCALE, SCALE)},
                           {5: 11})
    # Rounding: debts up, supply down.
    for shares in (1, 2, 10 ** 6, 10 ** 9 + 7):
        for index in (SCALE - 1, SCALE, SCALE + 1, 3 * SCALE // 2):
            yield case({0: (0, shares), 1: (shares, 0), 2: (0, shares), 3: (shares, shares)},
                       {token: (100000, 10 ** 15, index, index) for token in range(4)}, {token: 0 for token in range(5)})
    # What can be withdrawn is bounded by the pool, and the sum with the balance saturates.
    for pool in (0, 1, 4 * e, 5 * e, 6 * e, MAX):
        for total in (0, e, 5 * e, MAX):
            for supply in (0, 5 * e, MAX):
                yield case({1: (9 * e, supply), 2: (e, 0), 3: (0, supply)}, {1: (1, pool, SCALE, SCALE)}, {1: total, 3: total})
                yield case({0: (e, supply), 3: (0, supply)}, {0: (1, pool, SCALE, SCALE)}, {0: total})
    # Failures: each conversion, a missing reserve, and which of several is reported.
    over = (MAX, MAX)
    for borrow, supply in itertools.product((0, 1, MAX), repeat=2):
        for indexes in ((SCALE, SCALE), (SCALE + 1, SCALE), (SCALE, SCALE + 1), over, (0, 0)):
            for token in (0, 1):
                yield case({token: (borrow, supply), 3: (1, 0)}, {token: (1, 10 ** 15, *indexes)})
    for gone in range(6):
        yield case(owes, {gone: None})
        yield case({**owes, 3: over}, {gone: None, 3: (1, 1, *over)})
    for token in (0, 1, 2, 5):
        for px in (0, 1, 2 ** 40, 2 ** 50, 2 ** 57, 2 ** 62, MAX):
            for side in ((e, 0), (0, e), (MAX, MAX)):
                yield case({**owes, token: side}, {token: (px, MAX, SCALE, SCALE)})
    edge = 0x28F5C28F5C28F5C  # the first value that is refused
    for amount in (100 * (edge - 1), 100 * (edge - 1) + 1, 100 * edge - 1, 100 * edge):
        yield case({0: (amount, 0)}, {0: (1, 0, SCALE, SCALE)})
        yield case({0: (1, amount)}, {0: (1, MAX, SCALE, SCALE)})
    # Metadata on which the target panics.
    for decimals in ((8, 7), (0, 19), (0, 20), (0, 255)):
        for token in (0, 1, 2):
            yield case(owes, tokens=(*DECIMALS[:token], decimals, *DECIMALS[token + 1:]))
    for count in range(6):
        yield case(owes, tokens=DECIMALS[:count])
    # A refused withdrawal ends it; the steps before it stay.
    for token in range(6):
        for status in (0, 0x0C, 0x10, 0x12):
            yield case(owes, refused=(token, status))
        yield case({**owes, 3: (0, 4)}, refused=(token, 2), balances={token: 17 for token in range(1, 6)})
    short = {**owes, 0: (0, 10), 3: (0, 4)}  # token 0 does not cover the debts, so tokens 2, 3 and 5 are sold
    for token in range(6):
        for status in (0, 0x0C):
            yield case(short, refused=(token, status))
            yield case(short, refused=(token, status), balances={token: 17 for token in range(1, 6)})
    # Enough borrowed tokens to turn the map of missing amounts into a tree, and maps with two levels.
    many = ((2, 8),) * 90
    rng = random.Random(115)
    for count in (7, 31, 32, 33, 63, 64, 65, 66, 80):
        for owed in (1.0, 0.8):
            positions = {}
            for token in range(count + 1):
                borrowed = rng.randrange(1, 10 ** 12) if rng.random() < owed and token else 0
                positions[token] = borrowed, rng.randrange(10 ** 11)
            rows = {token: (rng.randrange(1, 10 ** 6), rng.randrange(10 ** 12), SCALE + rng.randrange(SCALE),
                            SCALE + rng.randrange(SCALE)) for token in positions}
            yield case(positions, rows, {token: rng.randrange(10 ** 12) for token in positions if token % 3}, tokens=many)
    for count in (3, 70):  # the exits with a small and a large map of missing amounts
        positions = {token: (token, 5) for token in range(count)}
        rows = {token: (10 ** 6, 10 ** 12, SCALE, SCALE) for token in range(count + 2)}
        for refused in ((0, 1), (2, 1), (count - 1, 1), (count, 1), (count + 1, 1)):
            yield case({**positions, count: (0, 8), count + 1: (0, 9)}, rows, tokens=many, refused=refused)
        yield case({**positions, count: (MAX, 8)}, rows, tokens=many)
        yield case(positions, {token: (0, 10 ** 12, SCALE, SCALE) for token in rows}, tokens=many)
    for _ in range(300):
        picked = [token for token in range(6) if rng.random() < 0.7]
        amount = lambda: rng.choice((0, 0, rng.randrange(10 ** rng.randrange(1, 14))))  # noqa: E731
        yield case({token: (amount(), amount()) for token in picked},
                   {token: (rng.randrange(1, 10 ** 7), rng.randrange(10 ** 13), SCALE + rng.randrange(SCALE),
                            SCALE + rng.randrange(SCALE)) for token in range(6)},
                   {token: rng.randrange(10 ** 12) for token in range(6) if rng.random() < 0.6})


def shown(rows):
    if rows is None:
        return "none"
    return " ".join("%d:%s" % (key, "/".join(map(str, row)) if isinstance(row, tuple) else row) for key, row in sorted(rows.items())) or "-"


def rows(rig):
    for case in cases():
        found = {rig.decide(case, layout) for layout in (0, 1)}
        if len(found) != 1:
            raise x.EvidenceError("map layouts disagree: %s" % found)
        result, actions, reports = found.pop()
        rig.reported = getattr(rig, "reported", 0) + reports
        enabled, tokens, positions, reserves, balances, refused = case
        yield "\t".join((str(enabled), " ".join("%d/%d" % row for row in tokens) or "-", shown(positions), shown(reserves),
                         shown(balances), "%d:%d" % refused if refused else "-", result, actions))


CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x2A8BE28 + 6, 0x01, 0x00),  # the switch
    (0x2A8C13E + 4, 0x18, 0x20),  # the pool's balance
    (0x2A8C146 + 2, 0x42, 0x47),  # the smaller of supply and pool
    (0x2A8C174 + 2, 0x43, 0x42),  # what is missing does not go below zero
    (0x2A8C217, 0x31, 0x09),  # token 0 at hand is rounded down
    (0x2A8C25D + 1, 0x01, 0x00),  # debts are rounded up
    (0x2A8C326 + 1, 0x86, 0x82),  # equal value is enough
    (0x2A8C391 + 2, 0x07, 0x09),  # status of a value out of range
    (0x2A8C4F8 + 1, 0x01, 0x00),  # the first orders sell
    (0x2A8C51B + 2, 0xDB, 0xC0),  # token 0 is not sold
    (0x2A8C585 + 1, 0x84, 0x85),  # borrowed tokens are not sold, in the tree
    (0x2A8C5B5 + 1, 0x84, 0x85),  # borrowed tokens are not sold, in the ring
    (0x2A8C76A + 2, 0xC0, 0xE4),  # nothing is bought without debts
    (0x2A8CA10 + 2, 0xE9, 0xE1),  # they buy what is missing
    (0x3693869 + 3, 0x58, 0x78),  # which index belongs to which side
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    relative = image.relative()
    if any(relative.get(slot) != target for slot, target in SLOTS.items()):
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
    for start in (TRADE, POSITIONS, TO_WEI, VALUE):
        start, end = image.exact_fde(start)
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in rig.seen]}
    result = json.dumps({"target_sha256": x.SHA256, "bodies": bodies, "controls": controls, "saturation_reports": rig.reported,
                         "rows": {str(ROWS.relative_to(ROOT)): {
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
