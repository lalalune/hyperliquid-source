#!/usr/bin/env python3
"""RE-010: interpret node #115's SetBole variant 18, which charges a system borrow to the suppliers.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the three vote_global.rs handlers from entry to return
with the operation 0x369be70, its checks, the write-back and the index reset left in place.

    python3 research/work-items/RE-010-node115-set-bole-adl/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-set-bole-adl/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "reset_index_115", PACKET.parent / "RE-010-node115-set-bole-reset-index/verify.py")
reset = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reset)
text, upsert, words = reset.text, reset.upsert, reset.words
HANDLERS, STATE, OUT, VOTE, TOKEN, SCALE, MAX = (
    reset.HANDLERS, reset.STATE, reset.OUT, reset.VOTE, reset.TOKEN, reset.SCALE, reset.MAX)

ROWS = ROOT / "src/exchange/tests/data/set_bole_adl.tsv"
RESULT = PACKET / "verification.json"
HEADER = "amount\treserve\tusers\tresult\treserve_after\tusers_after"
ADL, EQUITY, CHECK, STORE, USER, SHARES, DROP = (
    0x369BE70, 0x36A0040, 0x36945B0, 0x369A3D0, 0x369A210, 0x3692F30, (0x29339E0, 0x53DCFB0))
NOTHING, OVERFLOW = 0x1560A40, 0x4524E40
SLOTS = {0x64E6BC0: ADL, 0x64E7830: EQUITY, 0x64E7838: CHECK, 0x64E6BE0: STORE, 0x64E6498: USER, 0x64E6BB8: SHARES,
         0x64E0B20: NOTHING, 0x64E4EA8: OVERFLOW}
VARIANT, LIMIT = 18, MAX // 20
SYSTEM = int("bb" * 20, 16)
# borrow shares, borrow index, supply shares, supply index, cash, realized fee, pending fee
FIELDS = (0x40, 0x58, 0x60, 0x78, 0x18, 0x20, 0x28)
# Values the target builds on first use: the empty user row (as at 0x3f18080), and one whose value is not used here.
# The last word of each is its state, zero once it is built.
BUILT = dict(zip(range(0x64FB8B0, 0x64FB8F0, 8), (0, 8, 0, 0, 0, 0xF6401A, 0, 0))) | {0x64F01D8: 0}


class Rig(reset.Rig):
    below = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics.update(BUILT)
        self.slots[OVERFLOW] = self.overflow
        if Rig.below is None:
            Rig.below = text.closure(image, (ADL, STORE, USER, SHARES, *DROP, NOTHING),
                                     {*self.slots, *self.calls, text.UNWIND})
        self.real |= Rig.below

    def overflow(self, m):
        """Reports an addition that saturates."""

    def vote(self, entry, amount, reserve, users, layout, token=TOKEN):
        self.begin()
        self.place_meta(text.TOKENS, text.PAIRS)
        self.place_bole(reserve and reserve[:4], users, layout)
        if reserve:
            first, pointer, third, count = (self.memory.read(reset.RESERVES + 8 * at, 8) for at in range(4))
            record = (pointer + (third + 4) % first * 0xB8 + 8 if first != upsert.NICHE
                      else self.memory.read(pointer + 0x7F8, 8) + 0xB0 * 4)
            for at, value in zip(FIELDS, reserve):
                self.memory.write(record + at, 8, value)
        before = self.bole()[0]
        if reserve and tuple(int.from_bytes(before[TOKEN][at:at + 8], "little") for at in FIELDS) != reserve:
            raise x.Halt("reserve not placed")
        self.memory.put_bytes(VOTE, words(VARIANT, token, amount))
        self.run(entry, {x.RDI: OUT, x.RSI: VOTE, x.RDX: STATE})
        tag = self.memory.read(OUT, 2)
        word = self.memory.read(OUT + 8, 8)
        result = {text.OK: "ok", 0xF1: "241:%d" % self.memory.read(OUT + 2, 1), 0xFA: "250:%d" % word,
                  0x154: "340:%d" % word}.get(tag, str(tag))
        reserves, after = self.bole()
        if list(reserves) != list(before):
            raise x.Halt("a reserve was added or removed")
        totals = None
        for key, record in reserves.items():
            record, old = bytearray(record), bytearray(before[key])
            if key == TOKEN:
                totals = tuple(int.from_bytes(record[at:at + 8], "little") for at in FIELDS)
                for at in FIELDS:
                    record[at:at + 8] = old[at:at + 8] = bytes(8)
                record, old = record[:0xAC], old[:0xAC]  # the rest is padding
            if record != old:
                raise x.Halt("another reserve field changed")
        return result, totals, after


def people(system, *supplies):
    """Suppliers in address order, then the system address (above them) with its borrow pair."""
    rows = [(at + 1, ((TOKEN, (7, 8, 9, shares)),) if at % 2 else ((2, (1, 2, 3, 4)), (TOKEN, (7, 8, 9, shares))))
            for at, shares in enumerate(supplies)]
    if system is not None:
        rows.append((SYSTEM, ((1, (4, 3, 2, 1)), (TOKEN, (*system, 12, 0)))))
    return tuple(rows)


def cases():
    e = 10 ** 8
    pool = (300 * e, SCALE, 1000 * e, SCALE, 700 * e, 0, 0)
    two = (400 * e, 600 * e)
    debt = people((100 * e, 90 * e), *two)
    for amount in (0, 1, 10 * e, 90 * e - 1, 90 * e, 90 * e + 1, LIMIT - 1, LIMIT, MAX):
        yield amount, pool, debt
    yield MAX, None, debt
    for amount in (0, 5):
        yield amount, None, debt
        yield amount, pool, people(None, *two)  # no system user
        yield amount, pool, people(None, *two) + ((SYSTEM, ()),)  # one without the token
        yield amount, pool, people((6, 0), *two)  # one without debt
    grown = (300 * e, 2 * SCALE, 1000 * e, 3 * SCALE // 2, 900 * e + 12, 11, 12)
    odd = (300 * e, 3 * SCALE // 2 + 1, 1000 * e, SCALE + 7, 560 * e, 0, 0)
    for amount in (1, 2, 3, 10 * e + 1, 180 * e, 180 * e + 1):
        yield amount, grown, debt
        yield amount, odd, debt
    # The new supply index may not fall below half.
    heavy = (800 * e, SCALE, 1000 * e, SCALE, 200 * e, 0, 0)
    for amount in (500 * e - 1, 500 * e, 500 * e + 1, 700 * e):
        yield amount, heavy, people((1, 700 * e), *two)
    # The cut of the index is rounded up. This total makes one unit of the index visible.
    total = 10 ** 15 + 1
    for amount in (1, 3, total // 2, total // 2 + 1):
        yield (amount, (8 * 10 ** 14, SCALE, total, SCALE, 2 * 10 ** 14 + 1, 0, 0),
               people((10 ** 15, 7 * 10 ** 14), 4 * 10 ** 14, 6 * 10 ** 14 + 1))
    yield 1, (300 * e, SCALE, 1000 * e, SCALE // 2, 200 * e, 0, 0), debt
    yield 900 * e, (950 * e, SCALE, 800 * e, SCALE, 0, 0, 0), people((5, 900 * e), *two)  # the index would be negative
    for change in ((4, 700 * e - 1), (6, 1), (0, 50 * e), (0, 90 * e), (1, 0), (2, 0), (3, MAX), (1, MAX)):
        yield 90 * e, tuple(change[1] if at == change[0] else old for at, old in enumerate(pool)), debt
    yield 5, (300 * e, 1, 1000 * e, SCALE, 1000 * e, 0, 0), debt  # the write-off in shares is above the debt
    yield MAX // 21, (300 * e, 1, 1000 * e, SCALE, 1000 * e, 0, 0), debt  # and above u64::MAX
    yield 5, (300 * e, 0, 1000 * e, SCALE, 1000 * e, 0, 0), debt
    # Protocol fees count towards equity; the additions saturate.
    yield 10 * e, (*pool[:5], 3, 0), debt
    yield 10 * e, (*pool[:4], MAX - 5, 0, 0), debt
    yield 10 * e, (*pool[:4], 700 * e, MAX, 0), debt
    # The reset fails after the write-off was stored.
    yield 10 * e, grown, people((100 * e, 90 * e), MAX, 600 * e)
    yield 10 * e, pool, people((100 * e, 90 * e), MAX, MAX)
    yield 10 * e, pool, people((MAX, 90 * e), *(e * n for n in range(40)))


def rows(rig):
    joined = lambda values: "none" if values is None else "/".join(map(str, values))  # noqa: E731
    for amount, reserve, users in cases():
        runs = [(HANDLERS[0], layout) for layout in range(8)] + [(entry, layout) for entry in HANDLERS[1:]
                                                                 for layout in (0, 7)]
        found = {rig.vote(entry, amount, reserve, users, layout) for entry, layout in runs}
        if len(found) != 1:
            raise x.EvidenceError("runs disagree: %s" % found)
        (result, totals, after), = found
        yield "\t".join((str(amount), joined(reserve), reset.shown_users(users), result,
                         "=" if totals == reserve else joined(totals),
                         "=" if after == users else reset.shown_users(after)))
    for entry in HANDLERS:
        for token in (len(text.TOKENS), MAX):
            if rig.vote(entry, 5, None, (), 0, token)[0] != "250:%d" % token:
                raise x.EvidenceError("unknown token accepted")


CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x369C53F + 1, 0x86, 0x87),  # write-off above the debt
    (0x369C573 + 2, 0xE1, 0xC1),  # amount added to the cash
    (0x369C213 + 2, 0xC8, 0xC0),  # cut of the index
    (0x369C23F + 2, 0x00, 0x01),  # lowest index
    (0x369C23D + 1, 0x0B, 0x0A),  # result for an index that is too low
    (0x369C8DB + 4, 0x0C, 0x0D),  # result of every other refusal
    (0x36948E0 + 2, 0x01, 0x00),  # the debt may not grow
    (0x3694908 + 1, 0x97, 0x93),  # protocol equity may not fall
)


def control(image, address, original, replacement, baseline):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
    changed, stopped = 0, None
    try:
        for want, got in zip(baseline, rows(Rig(image, {address: replacement}))):
            changed += want != got
    except (x.Halt, x.EvidenceError, ValueError, KeyError) as error:
        stopped = str(error).split(":")[0]
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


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
    controls = [control(image, *row, lines) for row in CONTROLS]
    bodies = {}
    for start in (ADL, EQUITY, CHECK, STORE):
        start, end = image.exact_fde(start)
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in rig.seen]}
    result = {"target_sha256": x.SHA256, "bodies": bodies, "controls": controls,
              "rows": {str(ROWS.relative_to(ROOT)): {"count": len(lines), "sha256": hashlib.sha256(table.encode()).hexdigest()}}}
    shown = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if write:
        ROWS.write_text(table)
        RESULT.write_text(shown)
    elif RESULT.read_text() != shown or ROWS.read_text() != table:
        raise x.EvidenceError("stored rows or result differ")
    print("%s: %d rows" % (ROWS.relative_to(ROOT), len(lines)))
    for start, body in bodies.items():
        print("%s: %d/%d instructions interpreted" % (start, body["instructions"] - len(body["not_executed"]),
                                                      body["instructions"]))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
