#!/usr/bin/env python3
"""RE-010: interpret node #115's SetBole variant 19, which resets a borrow-lend index.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the operation 0x2761c40 with everything below it, over
B-tree and ring layouts of the three maps it reads, and the three vote_global.rs handlers from entry to return with the
operation and its twins left in place.

    python3 research/work-items/RE-010-node115-set-bole-reset-index/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-set-bole-reset-index/verify.py --write   # regenerate the rows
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

SPEC = importlib.util.spec_from_file_location("set_bole_115", PACKET.parent / "RE-010-node115-set-bole-votes/verify.py")
settings = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(settings)
text, upsert, words = settings.text, settings.upsert, settings.words
HANDLERS, STATE, OUT, VOTE = text.HANDLERS, text.STATE, text.OUT, text.VOTE

ROWS = ROOT / "src/exchange/tests/data/set_bole_reset_index.tsv"
RESULT = PACKET / "verification.json"
HEADER = "borrow\treserve\tusers\tresult\treserve_after\tusers_after"
RESET, CONVERT, STORE, EXISTS = 0x2761C40, 0x369B770, 0x369B650, 0x421B430
TWINS = (0x5490540, 0x54905D0)
SLOTS = {0x64E6480: CONVERT, 0x64E6488: STORE, 0x64E6BB0: EXISTS}
COMPARE, COMPARE_MARK, REALLOC = 0x64DFB50, x.MARK_BASE + 0x100, 0x635A7A0
BOLE, SCRATCH, VARIANT = STATE + 0x670, STATE + 0xC00, 19
RESERVES, USERS = BOLE + 0x58, BOLE + 0x88
TOKEN, SCALE, MAX = 5, 10 ** 14, text.MAX
# parent, keys, values, value size, parent index (the length follows it), edges
USER_NODE, TOKEN_NODE = (0, 0x270, 8, 0x38, 0x34C, 0x350), (0x160, 0x168, 0, 0x20, 0x1C0, 0x1C8)
TOTALS = (0x40, 0x58, 0x60, 0x78)  # borrow shares, borrow index, supply shares, supply index


class Rig(text.Rig):
    closures = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[COMPARE] = COMPARE_MARK
        self.slots.update({COMPARE_MARK: self.compare, REALLOC: self.reallocate})
        if Rig.closures is None:
            Rig.closures = text.closure(image, (RESET, *TWINS, EXISTS), {*self.slots, *self.calls, text.UNWIND})
        self.real |= Rig.closures

    def compare(self, m):
        left, right = (m.memory.bytes_at(m.regs[r], m.regs[x.RDX]) for r in (x.RDI, x.RSI))
        m.regs[x.RAX] = ((left > right) - (left < right)) & 0xFFFFFFFF

    def reallocate(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        kept = self.live.pop(old)
        at = self.take(size)
        m.memory.copy(at, old, min(kept, size))
        m.regs[x.RAX] = at

    def place(self, at, entries, key, row, gap, layout):
        """A map of {key, value} pairs; a ring row has `gap` zero bytes between them. Layout None is a ring."""
        if layout is None:
            return self.ring(at, [k + bytes(gap) + v for k, v in entries], row, len(entries) + 2, len(entries))
        memory, (parent, keys, values, size, tail, edges) = self.memory, layout

        def node(items, inner):
            base = self.take(edges + (96 if inner else 0))
            memory.write(base + parent, 8, 0)
            memory.write(base + tail + 2, 2, len(items))
            for index, (k, v) in enumerate(items):
                memory.put_bytes(base + keys + key * index, k)
                memory.put_bytes(base + values + size * index, v)
            return base

        root = height = 0
        if len(entries) > 8:
            root, height = node(entries[8::9], True), 1
            for edge in range(len(entries) // 9 + 1):
                child = node(entries[9 * edge:9 * edge + 8], False)
                memory.write(child + parent, 8, root)
                memory.write(child + tail, 2, edge)
                memory.write(root + edges + 8 * edge, 8, child)
        elif entries:
            root = node(entries, False)
        memory.put_bytes(at, words(upsert.NICHE, root, height, len(entries)))

    def walk(self, at, key, row, gap, layout):
        """The {key, value address} pairs of a map in order."""
        memory = self.memory
        first, pointer, third, count = (memory.read(at + 8 * word, 8) for word in range(4))
        if first != upsert.NICHE:
            slots = [pointer + (third + index) % first * row for index in range(count)]
            return [(memory.bytes_at(slot, key), slot + key + gap) for slot in slots]
        _, keys, values, size, tail, edges = layout

        def visit(node, height):
            length = memory.read(node + tail + 2, 2)
            for index in range(length + 1):
                if height:
                    yield from visit(memory.read(node + edges + 8 * index, 8), height - 1)
                if index < length:
                    yield memory.bytes_at(node + keys + key * index, key), node + values + size * index

        found = list(visit(pointer, third)) if pointer else []
        if len(found) != count:
            raise x.Halt("map length does not match its entries")
        return found

    def place_bole(self, reserve, users, layout):
        rows = [words(key) + upsert.neighbour(key) for key in (*range(1, 5), *range(6, 14))]
        if reserve:
            record = bytearray(upsert.neighbour(TOKEN))
            for at, value in zip(TOTALS, reserve):
                record[at:at + 8] = words(value)
            rows.insert(4, words(TOKEN) + bytes(record))
        if layout & 1:
            self.ring(RESERVES, rows, 0xB8, 16, 11)
        else:
            self.tree(RESERVES, rows, upsert.RESERVE_NODE)
        entries = []
        for address, tokens in users:
            self.place(SCRATCH, [(words(k), words(*v)) for k, v in tokens], 8, 0x28, 0, None if layout & 2 else TOKEN_NODE)
            entries.append((address.to_bytes(20, "big"), self.memory.bytes_at(SCRATCH, 0x20) + words(71, 72, 73)))
        self.place(USERS, entries, 20, 0x50, 4, None if layout & 4 else USER_NODE)
        self.memory.put_bytes(SCRATCH, bytes(0x20))

    def bole(self):
        reserves = {int.from_bytes(row[:8], "little"): row[8:] for row in self.entries(RESERVES, 0xB8)}
        users = []
        for address, at in self.walk(USERS, 20, 0x50, 4, USER_NODE):
            if self.memory.bytes_at(at + 0x20, 0x18) != words(71, 72, 73):
                raise x.Halt("the user's other fields changed")
            users.append((int.from_bytes(address, "big"), tuple(
                (int.from_bytes(key, "little"), tuple(self.memory.read(value + 8 * word, 8) for word in range(4)))
                for key, value in self.walk(at, 8, 0x28, 0, TOKEN_NODE))))
        return reserves, tuple(users)

    def settle(self, before):
        """The reserve under test after the run. Nothing else in any reserve may differ."""
        reserves, users = self.bole()
        if list(reserves) != list(before):
            raise x.Halt("a reserve was added or removed")
        totals = None
        for key, record in reserves.items():
            old = before[key]
            if key == TOKEN:
                totals = tuple(int.from_bytes(record[at:at + 8], "little") for at in TOTALS)
                record, old = bytearray(record), bytearray(old)
                for at in TOTALS:
                    record[at:at + 8] = old[at:at + 8] = bytes(8)
                record, old = record[:0xAC], old[:0xAC]  # the rest is padding, which a write does not preserve
            if record != old:
                raise x.Halt("another reserve field changed")
        return totals, users

    def operation(self, borrow, reserve, users, layout):
        self.begin()
        self.place_bole(reserve, users, layout)
        before = self.bole()[0]
        kept = set(self.live)
        result = self.run(RESET, {x.RDI: BOLE, x.RSI: TOKEN, x.RDX: borrow, x.RCX: STATE + 0xB9B, x.R8: STATE + 0x90}) & 0xFF
        if layout == 7 and set(self.live) != kept:  # trees of fewer than 32 rows are rebuilt as rings when written
            raise x.Halt("an allocation leaked")
        return (result, *self.settle(before))

    def handler(self, entry, borrow, reserve, users, layout, token=TOKEN):
        self.begin()
        self.place_meta(text.TOKENS, text.PAIRS)
        self.place_bole(reserve, users, layout)
        before = self.bole()[0]
        self.memory.put_bytes(VOTE, words(VARIANT, token, 1 - borrow))  # the vote holds the opposite of the argument
        self.run(entry, {x.RDI: OUT, x.RSI: VOTE, x.RDX: STATE})
        tag = self.memory.read(OUT, 2)
        result = {text.OK: "ok", 0xF1: "241:%d" % self.memory.read(OUT + 2, 1),
                  0xFA: "250:%d" % self.memory.read(OUT + 8, 8)}.get(tag, str(tag))
        return (result, *self.settle(before))


def holders(*legs):
    """One user per leg value; every second one also holds tokens on both sides of the one under test."""
    for at, (borrow, supply) in enumerate(legs):
        tokens = [(TOKEN, (31 + at, borrow, 41 + at, supply))]
        if at % 2:
            tokens = [(2, (1, 2, 3, 4)), *tokens, (7, (5, 6, 7, 8))]
        yield (at + 1) << (at * 8 % 152), tuple(tokens)


def cases():
    absent = ((3, ((2, (1, 2, 3, 4)),)), (4, ()))
    some = tuple(sorted(holders((0, 0), (1, 1), (3, 7), (10 ** 9 + 1, 10 ** 10 + 3))))
    yield None, some
    yield (0, SCALE, 0, SCALE), ()
    yield (9, 2 * SCALE, 8, 3 * SCALE), absent
    for index in (0, 1, SCALE - 1, SCALE, SCALE + 1, 3 * SCALE // 2, 7 * SCALE + 3):
        yield (77, index, 88, index), tuple(sorted(some + absent))
        yield (77, index, 88, SCALE + 5), some
        yield (77, SCALE + 5, 88, index), some
    crowd = tuple((key, (key, 10 ** 9 + key, 20 + key, 10 ** 10 + key)) for key in range(13))
    yield (77, SCALE + 5, 88, SCALE + 5), ((1, crowd), (2, crowd[4:]), (3, crowd[:5]))
    edge = MAX // 2
    for legs in (((MAX, MAX),), ((edge, edge),), ((edge + 1, edge + 1),), ((edge, edge), (1, 1)), ((edge, edge), (0, 0)),
                 ((edge, edge), (edge + 1, edge + 1)), ((edge + 1, edge + 1), (edge, edge))):
        for index in (SCALE, 2 * SCALE, 2 * SCALE + 1):
            yield (5, index, 6, index), tuple(sorted(holders(*legs)))
    yield (5, SCALE, 6, SCALE), tuple(sorted(holders((MAX, MAX), (1, 1))))
    yield (5, SCALE, 6, SCALE), tuple(sorted(holders((MAX, MAX), (0, 0))))
    yield (5, 3 * SCALE // 2, 6, 3 * SCALE // 2), tuple(sorted(holders(*((2 * n + 1, 2 * n + 3) for n in range(35)))))


def shown_users(users):
    return " ".join("%x=%s" % (address, ",".join("%d:%s" % (key, "/".join(map(str, legs))) for key, legs in tokens))
                    for address, tokens in users) or "-"


def rows(rig):
    joined = lambda values: "none" if values is None else "/".join(map(str, values))  # noqa: E731
    for reserve, users in cases():
        for borrow in (1, 0):
            found = {rig.operation(borrow, reserve, users, layout) for layout in range(8)}
            if len(found) != 1:
                raise x.EvidenceError("layouts disagree: %s" % found)
            (result, totals, after), = found
            if result != upsert.ACCEPTED and (totals, after) != (reserve, users):
                raise x.EvidenceError("a refused reset changed something")
            voted = {rig.handler(entry, borrow, reserve, users, layout) for entry in HANDLERS for layout in (0, 7)}
            # The handler reports subtype 12 whatever the operation returned, except for a token without a reserve.
            reported = "ok" if result == upsert.ACCEPTED else "241:%d" % (0 if reserve is None else 12)
            if voted != {(reported, totals, after)}:
                raise x.EvidenceError("handlers and operation disagree: %s" % voted)
            yield "\t".join((str(borrow), joined(reserve), shown_users(users), str(result), joined(totals),
                             "=" if after == users else shown_users(after)))
    for entry in HANDLERS:
        for token in (len(text.TOKENS), MAX):
            if rig.handler(entry, 1, None, (), 0, token)[0] != "250:%d" % token:
                raise x.EvidenceError("unknown token accepted")


CONTROLS = (  # (address of the changed byte, original, replacement)
    (0x369BA01 + 2, 0x45, 0x44),  # index chosen for the borrow side
    (0x369BA4F + 1, 0x01, 0x00),  # balance read for each side
    (0x369BC4D, 0x74, 0xEB),  # borrow balances round up
    (0x369BC6A + 1, 0x95, 0x94),  # only when there is a remainder
    (0x369BCA7 + 1, 0x82, 0x83),  # overflow of the new total
    (0x369BC8E + 1, 0x85, 0x84),  # overflow of one balance
    (0x369BD0B + 2, 0x00, 0x01),  # the new borrow index
    (0x369BD40 + 2, 0x00, 0x01),  # the new supply index
    (0x369B864 + 3, 0x09, 0x08),  # result for a missing reserve
    (0x369BE3D + 1, 0x07, 0x06),  # result for a total that does not fit
    (0x369BE0B + 1, 0x03, 0x04),  # result for a balance that does not fit
    (0x369B6AA + 3, 0x01, 0x00),  # balance written for each side
    (0x28D6EE0 + 2, 0xD6, 0xDE),  # the vote's side in the first handler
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
    if any(relative.get(slot) != target for slot, target in SLOTS.items()) or (
            relative.get(0x64DF588) != REALLOC or upsert.import_name(image, COMPARE) != "memcmp"):
        raise x.EvidenceError("slot binding moved")
    rig = Rig(image)
    lines = list(rows(rig))
    table = HEADER + "\n" + "\n".join(lines) + "\n"
    controls = [control(image, *row, lines) for row in CONTROLS]
    bodies = {}
    for start in (RESET, *TWINS, CONVERT, STORE):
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
