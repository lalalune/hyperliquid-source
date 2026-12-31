#!/usr/bin/env python3
"""RE-010: interpret the setting variants of node #115's SetBole vote.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the three vote_global.rs handlers from entry to
return, and the backstop liquidator operation 0x3694bb0 on its own. Hooks are those of the reserve vote packet, plus
the hash map lookup and insertion below that operation.

    python3 research/work-items/RE-010-node115-set-bole-votes/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-set-bole-votes/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import importlib.util
import itertools
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    "reserve_vote_115", PACKET.parent / "RE-010-node115-reserve-vote-text/verify.py")
text = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(text)
words, upsert, HANDLERS, STATE, OUT, VOTE = text.words, text.upsert, text.HANDLERS, text.STATE, text.OUT, text.VOTE

TESTS = ROOT / "src/exchange/tests/data"
VOTE_ROWS, TOKEN_ROWS = TESTS / "set_bole_votes.tsv", TESTS / "set_bole_liquidator.tsv"
RESULT = PACKET / "verification.json"
HEADERS = {VOTE_ROWS: "variant\tfields\tresult\twrites", TOKEN_ROWS: "stored\tcap\tlow\thigh\tresult\tafter"}

OPERATION, EXISTS = 0x3694BB0, 0x421B430
HASH, FIND, INSERT = 0x47172C0, 0x3ED6350, 0x3EC76D0
SLOTS = {0x64E6BE8: OPERATION, 0x64E6BB0: EXISTS}
STATE_SIZE, BOLE = 0x7C0, STATE + 0x670
LIMIT = text.MAX // 20
MAP, ENTRIES = x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x200
TOKEN = 5
# Variant numbers are the first word of the vote. The names in the target are known for 5 and 16.
FLAGS = {2: 0x7BC, 6: 0x7BA, 7: 0x7BB, 8: 0x6F0, 11: 0x7B8, 12: 0x7B9}
AMOUNTS = {13: 0x790, 14: 0x798, 15: 0x788, 17: 0x7B0}
LIQUIDATOR, FRACTION, RATE_LIMIT = 5, 9, 16


class Rig(text.Rig):
    closures = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        if Rig.closures is None:
            Rig.closures = text.closure(image, (EXISTS,), {*self.slots, text.UNWIND})
        self.real |= Rig.closures
        self.slots[OPERATION] = self.receive_token
        self.calls.update({HASH: self.hash, FIND: self.find, INSERT: self.insert})

    def receive_token(self, m):
        stack = [m.memory.read(m.regs[x.RSP] + 8 * at, 8) for at in range(2)]
        if m.regs[x.RDI] != BOLE:
            raise x.Halt("unexpected operation arguments")
        args = [m.regs[r] for r in (x.RSI, x.RDX, x.RCX, x.R8, x.R9)] + stack
        self.received = "%d:%s" % (args[0], ":".join(text.change(*args[at:at + 2]) for at in (1, 3, 5)))
        m.regs[x.RAX] = self.answer

    # The map below 0x3694bb0 keeps {value, hash, key} rows of 0x30 bytes; a lookup yields a pointer whose preceding
    # word is the row's index.
    def hash(self, m):
        if m.regs[x.RDX] != TOKEN:
            raise x.Halt("unexpected key")
        m.regs[x.RAX] = 0x1234

    def find(self, m):
        out, at = m.regs[x.RDI], ENTRIES - 0x40
        if (m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX]) != (MAP + 0x10, 0x1234, TOKEN):
            raise x.Halt("unexpected lookup")
        found = m.memory.read(MAP + 0x20, 8) > 1
        m.memory.write(at - 8, 8, 1)
        m.memory.put_bytes(out, words(not found, MAP + 0x10, at, 1, 2))

    def insert(self, m):
        if (m.regs[x.RSI], m.regs[x.RDX], m.regs[x.RCX], m.regs[x.R8]) != (MAP + 0x10, ENTRIES - 0x40, 1, 2):
            raise x.Halt("unexpected insertion")
        m.memory.copy(ENTRIES + 0x30, m.regs[x.R9], 0x20)
        m.memory.write(MAP + 0x20, 8, 2)
        m.memory.put_bytes(m.regs[x.RDI], words(MAP + 0x10, ENTRIES - 0x40))

    def operation(self, stored, changes):
        """Row 0 belongs to another token; the token under test has row 1."""
        self.begin()
        memory = self.memory
        memory.put_bytes(MAP + 0x10, words(8, ENTRIES, 2 if stored else 1))
        other = words(1, 11, 12, 13)
        memory.put_bytes(ENTRIES, other)
        if stored:
            cap, low, high = stored
            memory.put_bytes(ENTRIES + 0x30, words(cap is not None, 0x7777 if cap is None else cap, low, high))
        cap, low, high = changes
        self.real |= {OPERATION}
        result = self.run(OPERATION, {x.RDI: MAP, x.RSI: TOKEN, x.RDX: low[0], x.RCX: low[1], x.R8: high[0],
                                      x.R9: high[1]}, stack=cap) & 0xFF
        self.real -= {OPERATION}
        if memory.bytes_at(ENTRIES, 0x20) != other or memory.read(MAP + 0x20, 8) != 2:
            raise x.Halt("another row changed")
        tag, cap, low, high = (memory.read(ENTRIES + 0x30 + 8 * at, 8) for at in range(4))
        return result, ("-" if tag == 0 else str(cap), low, high)

    def setting(self, entry, variant, fields, answer, layout):
        self.begin()
        memory, self.answer, self.received = self.memory, answer, None
        self.place_meta(text.TOKENS, text.PAIRS)
        reserves = [words(key) + upsert.neighbour(key) for key in (1, 2, TOKEN, 6)]
        if layout:
            self.ring(STATE + 0x6C8, reserves, 0xB8, 5, 4)
        else:
            self.tree(STATE + 0x6C8, reserves, upsert.RESERVE_NODE)
        kept = set(self.live)
        vote = words(variant)
        if variant == FRACTION:
            vote += self.string(*fields)
        elif variant == RATE_LIMIT:
            for value in fields[:4]:
                vote += words(value is not None, 0x7777 if value is None else value)
            vote += words(*(value or 0 for value in fields[4:]))
        elif variant == LIQUIDATOR:
            cap, low, high, token = fields
            vote += words(cap is not None, 0x7777 if cap is None else cap) + self.string(low) + self.string(high)
            vote += words(token)
        else:
            vote += words(*fields)
        memory.put_bytes(VOTE, vote)
        before = memory.bytes_at(STATE, STATE_SIZE)
        self.run(entry, {x.RDI: OUT, x.RSI: VOTE, x.RDX: STATE})
        self.finish(kept)
        after = memory.bytes_at(STATE, STATE_SIZE)
        tag, low = memory.read(OUT, 2), memory.read(OUT + 2, 1)
        result = {text.OK: "ok", 0xF1: "241:%d" % low, 0xFA: "250", 0x154: "340:%d" % memory.read(OUT + 8, 8)}.get(
            tag, str(tag))
        if self.received is not None:
            if result != ("ok" if answer == upsert.ACCEPTED else "241:12"):
                raise x.Halt("the operation's result was not reported")
            return "ok", self.received
        return result, " ".join(writes(before, after, variant)) or "-"


def writes(before, after, variant):
    """The changed settings. Every changed byte must belong to one of them."""
    sizes = {at: 1 for at in FLAGS.values()} | dict.fromkeys((0x6E8, *AMOUNTS.values(), *range(0x730, 0x768, 8)), 8)
    changed = {at for at in range(STATE_SIZE) if before[at] != after[at]}
    for at, size in sorted(sizes.items()):
        if changed & set(range(at, at + size)):
            changed -= set(range(at, at + size))
            yield "%x=%d" % (at, int.from_bytes(after[at:at + size], "little"))
    if changed:
        raise x.Halt("unexpected write at %s" % sorted(map(hex, changed)))


AMOUNT_VALUES = (0, 1, LIMIT - 1, LIMIT, text.MAX)


def vote_cases():
    for variant in FLAGS:
        for value in (0, 1):
            yield variant, (value,)
    for variant in AMOUNTS:
        for value in AMOUNT_VALUES:
            yield variant, (value,)
    for number in text.FRACTIONS:
        yield FRACTION, (number,)
    yield RATE_LIMIT, (None,) * 7
    yield RATE_LIMIT, (11, 12, 13, 14, 15, 16, 17)
    for at in range(7):
        for value in AMOUNT_VALUES[at > 3:]:  # zero is the absent form of the last three
            yield RATE_LIMIT, tuple(value if i == at else None for i in range(7))
        yield RATE_LIMIT, tuple(LIMIT if i == at else 21 + i for i in range(7))
    for token in (*range(9), text.MAX):
        yield LIQUIDATOR, (None, None, None, token)
        yield LIQUIDATOR, (7, "1.5", "x", token)
    for cap in AMOUNT_VALUES:
        yield LIQUIDATOR, (cap, None, None, TOKEN)
    for low, high in (("1", "2"), ("2", "1"), ("0", "0"), (None, "3"), ("3", None), ("x", "1" * 101), ("1" * 101, "x"),
                      ("-1", "1"), ("1", "-1"), ("0.00005", "0.00015")):
        for cap in (None, 9, LIMIT):
            yield LIQUIDATOR, (cap, low, high, TOKEN)


def vote_rows(rig):
    for variant, fields in vote_cases():
        found = {rig.setting(entry, variant, fields, *run) for entry in HANDLERS
                 for run in ((upsert.ACCEPTED, 0), (upsert.REJECTED, 1))}
        if len(found) != 1:
            raise x.EvidenceError("handlers disagree: %s" % found)
        shown = " ".join(text.quoted(f) if isinstance(f, str) else "-" if f is None else str(f) for f in fields)
        yield "\t".join((str(variant), shown, *found.pop()))


def token_rows(rig):
    values = ((0, 0x7777), (1, 0x7777), (2, 0), (2, 5), (2, 9))
    for stored in (None, (None, 0, 0), (3, 6, 8), (None, 7, 0), (4, 9, 5)):
        for cap, low, high in itertools.product(((0, 0x7777), (1, 0x7777), (2, 70)), values, values):
            result, after = rig.operation(stored, (cap, low, high))
            if result not in (upsert.ACCEPTED, upsert.REJECTED):
                raise x.Halt("unexpected result byte")
            yield "\t".join(("none" if stored is None else "%s/%d/%d" % ("-" if stored[0] is None else stored[0], *stored[1:]),
                             *(text.change(*c) for c in (cap, low, high)), str(result), "%s/%d/%d" % after))


FAMILIES = {VOTE_ROWS: vote_rows, TOKEN_ROWS: token_rows}
CONTROLS = (  # (address of the changed byte, original, replacement, rows it must affect)
    (0x3694C5B + 3, 0x01, 0x02, TOKEN_ROWS),  # cleared lower bound
    (0x3694C70 + 3, 0x01, 0x02, TOKEN_ROWS),  # cleared upper bound
    (0x3694CBA + 2, 0x92, 0x96, TOKEN_ROWS),  # equal bounds
    (0x3694CB3 + 2, 0x95, 0x94, TOKEN_ROWS),  # absent upper bound
    (0x3694CD2 + 3, 0x01, 0x02, TOKEN_ROWS),  # cleared cap
    (0x3694CF0 + 3, 0x10, 0x18, TOKEN_ROWS),  # destination of the lower bound
    (0x421B47F, 0x74, 0x75, VOTE_ROWS),  # token without a reserve
    (0x28D61C9 + 3, 0x90, 0x98, VOTE_ROWS),  # destination of one amount in the first handler
    (0x28D60BF + 1, 0x83, 0x87, VOTE_ROWS),  # strict limit of one rate limit in the first handler
    (0x28D6FFF + 1, 0x02, 0x03, VOTE_ROWS),  # change tag of the cap in the first handler
)


def control(image, address, original, replacement, path, baseline):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, FAMILIES[path](Rig(image, {address: replacement}))):
            changed += want != got
    except (x.Halt, x.EvidenceError, ValueError, KeyError):
        stopped = True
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
    rows = {path: list(family(rig)) for path, family in FAMILIES.items()}
    tables = {path: HEADERS[path] + "\n" + "\n".join(lines) + "\n" for path, lines in rows.items()}
    controls = [control(image, *row, rows[row[3]]) for row in CONTROLS]
    bodies = {}
    for start in (*HANDLERS, OPERATION, EXISTS):
        start, end = image.exact_fde(start)
        offset = image.offset(start)
        bodies[hex(start)] = {"end": hex(end), "executed": sum(1 for va in rig.seen if start <= va < end),
                              "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest()}
        if start not in HANDLERS:
            body = [row.va for row in x.decode_range(image, start, end)]
            bodies[hex(start)].update(instructions=len(body), not_executed=[hex(va) for va in body if va not in rig.seen])
    result = {"target_sha256": x.SHA256, "bodies": bodies, "controls": controls,
              "rows": {str(path.relative_to(ROOT)): {"count": len(rows[path]),
                                                     "sha256": hashlib.sha256(table.encode()).hexdigest()}
                       for path, table in tables.items()}}
    shown = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if write:
        for path, table in tables.items():
            path.write_text(table)
        RESULT.write_text(shown)
    elif RESULT.read_text() != shown or any(path.read_text() != table for path, table in tables.items()):
        raise x.EvidenceError("stored rows or result differ")
    for path, lines in rows.items():
        print("%s: %d rows" % (path.relative_to(ROOT), len(lines)))
    for start, body in bodies.items():
        print("%s: %d%s instructions interpreted" % (start, body["executed"], "/%d" % body["instructions"]
                                                     if "instructions" in body else ""))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
