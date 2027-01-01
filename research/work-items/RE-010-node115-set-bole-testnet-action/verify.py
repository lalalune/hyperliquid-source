#!/usr/bin/env python3
"""RE-010: interpret SetBole variants 4 and 10 of node #115, and the backstop order size that variant 4 controls.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the three vote_global.rs handlers from entry to return,
and the three copies of the order function 0x276e8c0 up to the order they place.

    python3 research/work-items/RE-010-node115-set-bole-testnet-action/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-set-bole-testnet-action/verify.py --write   # regenerate the rows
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
    "set_bole_votes_115", PACKET.parent / "RE-010-node115-set-bole-votes/verify.py")
votes = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(votes)
text, words, MAX = votes.text, votes.words, votes.text.MAX
HANDLERS, STATE, OUT, VOTE = votes.HANDLERS, votes.STATE, votes.OUT, votes.VOTE

TESTS = ROOT / "src/exchange/tests/data"
TIME_ROWS, ACTION_ROWS, SIZE_ROWS = (TESTS / name for name in (
    "set_bole_time_constant.tsv", "set_bole_testnet_action.tsv", "backstop_order_size.tsv"))
RESULT = PACKET / "verification.json"
HEADERS = {TIME_ROWS: "text\tresult\tstored", ACTION_ROWS: "chain\ttoken\tamount\toperation\tresult\tcall",
           SIZE_ROWS: "time_constant\tinterval_s\tsize\tpx\tmin_value\torder"}

CHECKS, TO_F64 = (0x22D9600, 0x4D603D0), 0x421E630
ACTIONS, OPERATIONS = (0x2C74A70, 0x560A360, 0x560A170), (0x2C74E40, 0x560A550, 0x560ADA0)
CHAIN = (0xB9A, 0xB9A, 0x170A)  # the state of the third handler is laid out differently up there
SIGNED, UNSIGNED = 0x63F0160, 0x63F00D0  # i128 and u128 to binary64, compared in RE-002-node115-uint-float-source
AMOUNT = 0x3C4A730
SLOTS = {0x64E4E60: text.PARSE, 0x64E4E68: 0x5C44B40, 0x64E6AE8: TO_F64, 0x64E1888: SIGNED, 0x64E61E8: UNSIGNED,
         0x64E7460: 0x63F0080, 0x64E1890: 0x63EFE40, 0x64DFAF8: 0x63EFEC0, 0x64E7B78: AMOUNT, 0x64E4F80: 0x3D1A070}
TIME, ACTION, MAINNET = 4, 10, 3
USER = bytes(range(0x41, 0x55))
REFUSED = bytes([0x89, 1]) + bytes(range(2, 0x70))  # what the operation is made to report

# The order function, what it calls to place the order, and what drops the reply. 0x64f01d8 guards a value built on first use.
SIZES = ((0x276E8C0, 0x22E7620, 0x27774F0), (0x5939BB0, 0x5AF14E0, 0x59487F0), (0x5939610, 0x5AF1060, 0x59487F0))
MIN_VALUE, ONCE = 0x3D1A070, {0x64F01D8: 0}
SYSTEM, PAIR, SIDE, FLAG = bytes([0xBB] * 20), 3, 1, 0


class Rig(votes.Rig):
    below = None

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.slots.update({SIGNED: self.signed, UNSIGNED: self.unsigned})
        self.calls.update(dict.fromkeys(OPERATIONS, self.operate))
        if Rig.below is None:
            Rig.below = text.closure(image, (*CHECKS, TO_F64, *ACTIONS), {*self.slots, *self.calls, text.UNWIND})
        self.real |= Rig.below

    def signed(self, m):
        value = m.regs[x.RDI] | m.regs[x.RSI] << 64
        m.xmm_result = x.to_bits(float(value - (1 << 128) * (value >> 127)))

    def unsigned(self, m):
        m.xmm_result = x.to_bits(float(m.regs[x.RDI] | m.regs[x.RSI] << 64))

    def operate(self, m):
        present, amount, token, kind = struct.unpack("<3QB", m.memory.bytes_at(m.regs[x.RCX], 25))
        if m.regs[x.RSI] != STATE or present > 1 or m.memory.bytes_at(m.regs[x.RDX], 20) != USER:
            raise x.Halt("unexpected operation arguments")
        self.called = "%s:%d:%d" % (amount if present else "-", token, kind)
        m.memory.put_bytes(m.regs[x.RDI], self.reply)

    def cast(self, entry, vote, chain=0):
        """The result tag with its payload, and the state before and after."""
        self.begin()
        self.take(0x1000)  # the chain byte of the third handler lies beyond the usual state
        memory, self.called = self.memory, None
        self.place_meta(text.TOKENS, text.PAIRS)
        memory.write(STATE + CHAIN[HANDLERS.index(entry)], 1, chain)
        kept = set(self.live)
        memory.put_bytes(VOTE, b"".join(self.string(part) if part is None or isinstance(part, str) else part for part in vote))
        before = memory.bytes_at(STATE, votes.STATE_SIZE)
        self.run(entry, {x.RDI: OUT, x.RSI: VOTE, x.RDX: STATE})
        self.finish(kept)
        return memory.read(OUT, 2), before, memory.bytes_at(STATE, votes.STATE_SIZE)

    def time_constant(self, entry, number):
        tag, before, after = self.cast(entry, (words(TIME), number))
        if before[:0x670] + before[0x680:] != after[:0x670] + after[0x680:]:
            raise x.Halt("another setting changed")
        if tag != text.OK:
            if before != after:
                raise x.Halt("a refused vote changed the setting")
            return str(tag), "="
        present, bits = struct.unpack("<2Q", after[0x670:0x680])
        if present != (number is not None):
            raise x.Halt("unexpected option tag")
        return "ok", "%016x" % bits if present else "none"

    def action(self, entry, chain, token, amount, kind, refuse):
        self.reply = REFUSED if refuse else words(text.OK)
        tag, before, after = self.cast(entry, (words(ACTION), amount, words(token), words(kind), USER), chain)
        if before != after:
            raise x.Halt("a setting changed")
        if self.called:
            if tag != struct.unpack_from("<H", self.reply)[0] or refuse and self.memory.bytes_at(OUT, 0x70) != REFUSED:
                raise x.Halt("the operation's result was not passed on")
            return "called", self.called
        if tag == text.OK:
            raise x.Halt("success without the operation")  # the payload of 0xfa is a leftover pointer, so it is not compared
        return str(tag), "-"

    def order(self, functions, constant, interval, size, px, value):
        """The order placed for the system address, after the three sizes are known."""
        entry, place, drop = functions
        self.begin()
        memory, placed = self.memory, []

        def receive(m):
            at = m.regs[x.RSI]
            row = [m.memory.read(at + n, 8) for n in (0, 8, 0x10, 0x20, 0x28)] + [m.memory.read(at + n, 1) for n in (0x30, 0x31)]
            if row[:1] + row[2:] != [1, 1, px, PAIR, SIDE, FLAG] or m.memory.bytes_at(m.regs[x.RDX], 20) != SYSTEM:
                raise x.Halt("unexpected order: %s" % row)
            placed.append(row[1])
            m.memory.put_bytes(m.regs[x.RDI], words(text.OK))

        def least(m):
            if [m.regs[r] for r in (x.RDI, x.RSI)] != [STATE + 0x90, PAIR]:
                raise x.Halt("unexpected pair")
            m.regs[x.RAX] = value

        self.slots[MIN_VALUE] = least
        hooks = {place: receive, drop: lambda m: None}
        self.calls.update(hooks)
        memory.statics.update(ONCE)
        memory.put_bytes(OUT, struct.pack("<Q2d", constant is not None, 1e300 if constant is None else constant, interval) + SYSTEM)
        memory.put_bytes(VOTE, words(PAIR, size, px, STATE) + bytes((SIDE, FLAG)))
        self.run(entry, {x.RDI: OUT, x.RSI: VOTE})
        return str(*placed) if placed else "none"


def agree(found):
    found = set(found)
    if len(found) != 1:
        raise x.EvidenceError("copies disagree: %s" % found)
    return found.pop()


def shown(values):
    return "\t".join("none" if v is None else text.quoted(v) if isinstance(v, str) else str(v) for v in values)


NUMBERS = (*text.NUMBERS, "60", "3.3", "0.1", "86400", "0.30000000000000004", "2.675", "1234567.891", "-0.1", "-1e-28",
           "123456789012345.678", "0.0000000000000000000000000001", "9007199254740993", "9007199254740992.5")


def time_rows(rig):
    for number in (None, *NUMBERS):
        yield shown((number,)) + "\t" + "\t".join(agree(rig.time_constant(entry, number) for entry in HANDLERS))


def action_cases():
    for chain in (0, 1, 2, 3, 4, 255):
        for token, amount in ((5, None), (5, "1.5"), (99, "x")):
            yield chain, token, amount, 1
    for kind in range(4):
        yield 2, 5, None, kind
        yield 2, 0, "2", kind
    for token in (*range(9), MAX):
        for amount in (None, "0", "1", "0.00001", "x", "1" * 101):
            yield 2, token, amount, 0
    for amount in NUMBERS:
        for token in (0, 1, 5):
            yield 2, token, amount, 3


def action_rows(rig):
    for case in action_cases():
        yield shown(case) + "\t" + "\t".join(
            agree(rig.action(entry, *case, refuse) for entry in HANDLERS for refuse in (False, True)))


def size_cases():
    e = 10 ** 8
    for constant in (None, 0.0, -0.0, 1e-9, 0.5, 2.999, 3.0, 3.0000000000000004, 3.3, 6.0, 60.0, 3600.0, 1e9, 1e300):
        for interval in (0.0, 3.0):
            for size in (0, 1, 1000 * e):
                yield constant, interval, size, 100, 0
    for size in (1, 10 * e, 10 ** 12, (1 << 53) + 1, (1 << 63) - 1):
        for px in (1, 7, 10 ** 6, 5 * 10 ** 13, 5 * 10 ** 13 + 1, MAX):
            for value in (0, 1, 10 * e, 10 * e + 3, (1 << 63) - 1):
                yield 60.0, 3.0, size, px, value
                yield None, 3.0, size, px, value


def size_rows(rig):
    for case in size_cases():
        yield shown(map(repr_float, case)) + "\t" + agree(rig.order(functions, *case) for functions in SIZES)


def repr_float(value):
    return Bits(value) if isinstance(value, float) else value


class Bits(float):
    def __str__(self):
        return "%016x" % x.to_bits(float(self))


FAMILIES = {TIME_ROWS: time_rows, ACTION_ROWS: action_rows, SIZE_ROWS: size_rows}
CONTROLS = (  # (table, address of the changed byte, original, replacement)
    (TIME_ROWS, 0x22D9630 + 3, 0x64, 0x63),  # longest time constant
    (TIME_ROWS, 0x22D96C0 + 1, 0x86, 0x82),  # zero is accepted
    (TIME_ROWS, 0x28D6DA3 + 1, 0x01, 0x02),  # tag of a stored time constant
    (ACTION_ROWS, 0x28D662E + 6, 0x03, 0x02),  # the refused chain
    (ACTION_ROWS, 0x2C74A8D, 0x73, 0x77),  # token bound
    (ACTION_ROWS, 0x2C74ACA + 4, 0x65, 0x64),  # longest amount
    (SIZE_ROWS, 0x276E8EB + 2, 0x01, 0x02),  # tag of the time constant
    (SIZE_ROWS, 0x276E922, 0x72, 0x76),  # interval equal to the time constant
    (SIZE_ROWS, 0x276E8DC + 2, 0x00, 0x01),  # largest value of an order
    (SIZE_ROWS, 0x276EB6C + 3, 0xFF, 0x00),  # the smallest size is rounded up
    (SIZE_ROWS, 0x276EB73 + 2, 0x46, 0x47),  # the smallest size wins over the cap
)


def control(image, path, address, original, replacement, baseline):
    if image.blob[image.offset(address)] != original:
        raise x.EvidenceError("control byte moved: %#x holds %#x" % (address, image.blob[image.offset(address)]))
    changed, stopped = 0, None
    try:
        for want, got in zip(baseline, FAMILIES[path](Rig(image, {address: replacement}))):
            changed += want != got
    except (x.Halt, x.EvidenceError, text.x.Panicked, ValueError, KeyError) as error:
        stopped = str(error).split(":")[0]
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address)
    return {"va": hex(address), "from": original, "to": replacement, "rows": path.name, "rows_changed": changed, "stopped": stopped}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    relative = image.relative()
    if any(relative.get(slot) != target for slot, target in SLOTS.items()):
        raise x.EvidenceError("slot binding moved")
    rig = Rig(image)
    lines = {path: list(family(rig)) for path, family in FAMILIES.items()}
    tables = {path: HEADERS[path] + "\n" + "\n".join(rows) + "\n" for path, rows in lines.items()}
    controls = [control(image, path, *row, lines[path]) for path, *row in CONTROLS]
    bodies = {}
    for start in (*CHECKS, TO_F64, *ACTIONS, AMOUNT, *(row[0] for row in SIZES)):
        start, end = image.exact_fde(start)
        offset = image.offset(start)
        body = [row.va for row in x.decode_range(image, start, end)]
        bodies[hex(start)] = {"end": hex(end), "sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
                              "instructions": len(body), "not_executed": [hex(va) for va in body if va not in rig.seen]}
    result = {"target_sha256": x.SHA256, "bodies": bodies, "controls": controls,
              "rows": {str(path.relative_to(ROOT)): {"count": len(lines[path]), "sha256": hashlib.sha256(table.encode()).hexdigest()}
                       for path, table in tables.items()}}
    text_result = json.dumps(result, indent=1) + "\n"
    if write:
        for path, table in tables.items():
            path.write_text(table, encoding="utf-8")
        RESULT.write_text(text_result, encoding="utf-8")
    elif RESULT.read_text(encoding="utf-8") != text_result or any(path.read_text(encoding="utf-8") != table for path, table in tables.items()):
        raise x.EvidenceError("stored rows or result differ")
    for path, rows in lines.items():
        print("%s: %d rows" % (path.relative_to(ROOT), len(rows)))
    for start, body in bodies.items():
        print("%s: %d/%d instructions interpreted" % (start, body["instructions"] - len(body["not_executed"]), body["instructions"]))
    print("controls: %d, all effective" % len(controls))


if __name__ == "__main__":
    main()
