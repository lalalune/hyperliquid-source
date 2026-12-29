#!/usr/bin/env python3
"""RE-010: interpret how node #115 chooses the price and size of a backstop liquidator order.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x2c75420 and its two twins from entry to return, with
the price 0x3695f00, the tick 0x3be2a50 and the order function below them.

    python3 research/work-items/RE-010-node115-backstop-order/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-backstop-order/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "set_bole_testnet_115", PACKET.parent / "RE-010-node115-set-bole-testnet-action/verify.py")
sizes = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sizes)
votes, text, words, MAX, STATE = sizes.votes, sizes.text, sizes.words, sizes.MAX, sizes.STATE
upsert = text.upsert

ROWS = ROOT / "src/exchange/tests/data/backstop_orders.tsv"
RESULT = PACKET / "verification.json"
HEADER = "token\tsell\tamount\tinterval_s\ttime_constant\toracle_px\tbounds\tpair_px\tmin_value\tfixed_tick\torder"

# Each entry with the functions below it: the order function, what places the order, and what drops the reply.
ENTRIES = dict(zip((0x2C75420, 0x560B5F0, 0x560B7F0), sizes.SIZES))
SHIFTED = 0x560B7F0  # its state is laid out differently above the part compared here
LIMIT_PX, TICK, LOTS, PAIR_PX, RING_FIND = 0x3695F00, 0x3BE2A50, 0x434F580, 0x3C11570, 0x4556410
HASH, FIND = 0x47172C0, 0x3ED2A10
SLOTS = {0x64E7EC8: LIMIT_PX, 0x64E4E90: PAIR_PX, 0x64E4EF0: LOTS, 0x64E4F80: sizes.MIN_VALUE, 0x64E1890: 0x63EFE40}
BOUNDS, FIXED = STATE + 0x680, STATE + 0xD8  # maps whose entry pointer is at +8 and length at +0x10
OTHER = 101  # a token that is not traded


class Rig(sizes.Rig):
    under = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.calls.update({HASH: self.hash, FIND: self.find})
        self.slots[PAIR_PX] = self.pair_px
        self.slots[sizes.MIN_VALUE] = self.least
        if Rig.under is None:
            Rig.under = text.closure(image, (LIMIT_PX, TICK, LOTS, RING_FIND, *(row[0] for row in sizes.SIZES)),
                                     {*self.slots, *self.calls, *(at for row in sizes.SIZES for at in row[1:]), text.UNWIND})
        self.real |= Rig.under

    def hash(self, m):
        self.hashed = m.regs[x.RDX]
        m.regs[x.RAX] = 0x1234

    def find(self, m):
        if (m.regs[x.RDI], m.regs[x.RSI], m.memory.read(m.regs[x.RDX], 8)) != (BOUNDS, 0x1234, self.hashed):
            raise x.Halt("unexpected lookup")
        keys = [m.memory.read(self.table + 0x30 * at + 0x28, 8) for at in range(m.memory.read(BOUNDS + 0x10, 8))]
        m.regs[x.RAX] = self.hashed in keys
        m.regs[x.RDX] = keys.index(self.hashed) if self.hashed in keys else 0
        m.keep_rdx = True

    def pair_px(self, m):
        books = STATE + 0x3AD8 + (0xB70 if self.entry == SHIFTED else 0)
        if [m.regs[r] for r in (x.RDI, x.RDX)] != [STATE + 0x80, books]:
            raise x.Halt("unexpected price arguments")
        self.priced = m.regs[x.RSI]
        m.regs[x.RAX] = self.case[7]

    def least(self, m):
        if [m.regs[r] for r in (x.RDI, x.RSI)] != [STATE + 0x90, self.priced]:
            raise x.Halt("unexpected pair")
        m.regs[x.RAX] = self.case[8]

    def place_order(self, entry, case, layout):
        token, sell, amount, interval, constant, oracle, bounds, _, _, fixed = self.case = case
        self.entry = entry
        self.begin()
        self.take(0x1000)
        memory, placed = self.memory, []
        memory.statics.update(sizes.ONCE)
        self.place_meta(text.TOKENS, text.PAIRS)
        reserves = []
        for key in (1, 2, 4, 5, 6):
            data = bytearray(upsert.neighbour(key))
            data[0x10:0x18] = words(oracle if key == token else 77)
            reserves.append(words(key) + bytes(data))
        if layout:
            self.ring(STATE + 0x6C8, reserves, 0xB8, 6, 4)
        else:
            self.tree(STATE + 0x6C8, reserves, upsert.RESERVE_NODE)
        memory.put_bytes(STATE + 0x670, struct.pack("<Qd", constant is not None, 1e300 if constant is None else constant))
        rows = [] if bounds is None else [(token, *bounds)]
        rows = [(OTHER, 5, 6)] * (layout if rows else 2 * layout) + rows
        self.table = self.take(0x30 * len(rows) + 1)
        for at, (key, low, high) in enumerate(rows):
            memory.put_bytes(self.table + 0x30 * at, words(0, 0x7777, low, high, 0x1234, key))
        memory.put_bytes(BOUNDS, words(8, self.table, len(rows)))
        base = next((pair[0] for at, pair in enumerate(text.PAIRS) if at in text.TOKENS[token][2] and pair[1] == 0), 0)
        special = self.take(16)
        memory.put_bytes(special, words(0x1234, base if fixed else base + 1))
        memory.put_bytes(FIXED, words(1, special, 1))
        kept = set(self.live)
        function, place, drop = ENTRIES[entry]

        def receive(m):
            at = m.regs[x.RSI]
            one, size, also, px, pair = (m.memory.read(at + n, 8) for n in (0, 8, 0x10, 0x20, 0x28))
            side, flag = (m.memory.read(at + n, 1) for n in (0x30, 0x31))
            if (one, also, flag) != (1, 1, 0) or pair != self.priced or m.memory.bytes_at(m.regs[x.RDX], 20) != sizes.SYSTEM:
                raise x.Halt("unexpected order")
            placed.append("%d:%d:%d:%d" % (pair, size, px, side))
            m.memory.put_bytes(m.regs[x.RDI], words(text.OK))

        self.calls.update({place: receive, drop: lambda m: None})
        self.real |= {function}
        self.xmm[0] = x.to_bits(interval)
        before = memory.bytes_at(STATE, votes.STATE_SIZE)
        self.run(entry, {x.RDI: STATE, x.RSI: token, x.RDX: sell, x.RCX: amount})
        self.finish(kept)
        if memory.bytes_at(STATE, votes.STATE_SIZE) != before:
            raise x.Halt("the state changed")
        return str(*placed) if placed else "none"


def cases():
    e = 10 ** 8

    def case(token=5, sell=1, amount=1000 * e, interval=3.0, constant=60.0, oracle=123456, bounds=None, px=1000, least=0, fixed=0):
        return token, sell, amount, interval, constant, oracle, bounds, px, least, fixed

    for sell in (0, 1):
        for token in range(8):  # 0, 3 and 7 have no reserve, 4 lists no pair, and 5 skips a pair quoted in token 3
            for amount in (0, 1, 10 ** 12):
                yield case(token=token, sell=sell, amount=amount)
        # Rounding, the tick and its limits.
        for oracle in (0, 1, 49, 50, 99, 100, 101, 149, 150, 151, 199, 200, 201, 99502, 99503, 100000, 101010, 101011, 994999, 1000000,
                       1010101, 123456789, 9950248756, 10 ** 12 + 7, 5 * 10 ** 15 + 3, (1 << 53) + 1, 10 ** 19, (1 << 63) + 1,
                       MAX - 2048, MAX):
            for token in (1, 2, 5, 6):
                for fixed in (0, 1):
                    yield case(token=token, sell=sell, oracle=oracle, fixed=fixed)
        # 123456 sells at 122230 and buys at 124070.
        for bounds in ((0, 0), (122229, 0), (122230, 0), (122231, 0), (999999, 0), (0, 124069), (0, 124070), (0, 124071), (0, 1),
                       (200000, 1), (1, MAX), (MAX, 0)):
            for token in (2, 5):
                yield case(token=token, sell=sell, bounds=bounds)
        # The size: lots of the token, the cap from the pair's price, then the order function.
        for token in (1, 2, 5, 6):
            for amount in (0, 1, 10 ** 5 - 1, 10 ** 5, 10 ** 6 - 1, 10 ** 6, 10 ** 13 + 5, MAX):
                for least in (0, 10 * e):
                    yield case(token=token, sell=sell, amount=amount, least=least)
                    yield case(token=token, sell=sell, amount=amount, least=least, constant=None)
        for px in (1, 7, 5 * 10 ** 12, 5 * 10 ** 13, 5 * 10 ** 13 + 1, MAX):
            for least in (0, 10 * e):
                yield case(sell=sell, px=px, least=least, constant=None, amount=10 ** 15)
        for constant in (None, 0.0, 2.0, 3.0, 4.0, 1e9):
            for interval in (0.0, 3.0):
                yield case(sell=sell, constant=constant, interval=interval)


def rows(rig):
    real = lambda v: "none" if v is None else "%016x" % x.to_bits(v)  # noqa: E731
    for case in cases():
        order = sizes.agree(rig.place_order(entry, case, layout) for entry in ENTRIES for layout in (0, 1))
        token, sell, amount, interval, constant, oracle, bounds, px, least, fixed = case
        yield "\t".join(map(str, (token, sell, amount, real(interval), real(constant), oracle,
                                  "none" if bounds is None else "%d/%d" % bounds, px, least, fixed, order)))


CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x2C754AB + 3, 0x01, 0x02),  # a table with one row
    (0x2C75516 + 1, 0x01, 0x00),  # which bound belongs to which side
    (0x2C7552B, 0x40, 0x41),  # the direction of the bound
    (0x2C75577 + 2, 0x42, 0x47),  # the smaller of the two sizes
    (0x2C7557B + 2, 0xED, 0xE4),  # only a sell needs one lot
    (0x3696024, 0x58, 0x40),  # the listed pairs
    (0x369613C + 3, 0x01, 0x02),  # the lowest price
    (0x369618D + 2, 0x44, 0x45),  # which side moves up a tick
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
        changed, stopped = 0, None
        try:
            for want, got in zip(lines, rows(Rig(image, {address: replacement}))):
                changed += want != got
        except (x.Halt, x.EvidenceError, x.Panicked, ValueError, KeyError) as error:
            stopped = str(error).split(":")[0]
        if not changed and not stopped:
            raise x.EvidenceError("control %#x has no effect" % address)
        controls.append({"va": hex(address), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped})
    bodies = {}
    for start in (*ENTRIES, LIMIT_PX, TICK, LOTS):
        start, end = image.exact_fde(start)
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in rig.seen]}
    result = json.dumps({"target_sha256": x.SHA256, "bodies": bodies, "controls": controls, "rows": {
        str(ROWS.relative_to(ROOT)): {"count": len(lines), "sha256": hashlib.sha256(table.encode()).hexdigest()}}}, indent=1) + "\n"
    if write:
        ROWS.write_text(table, encoding="utf-8")
        RESULT.write_text(result, encoding="utf-8")
    elif RESULT.read_text(encoding="utf-8") != result or ROWS.read_text(encoding="utf-8") != table:
        raise x.EvidenceError("stored rows or result differ")
    print("%s: %d rows" % (ROWS.relative_to(ROOT), len(lines)))
    for start, body in bodies.items():
        print("%s: %d/%d instructions interpreted" % (start, body["instructions"] - len(body["not_executed"]), body["instructions"]))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
