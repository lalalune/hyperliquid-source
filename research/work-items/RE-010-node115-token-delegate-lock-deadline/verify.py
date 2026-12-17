#!/usr/bin/env python3
"""RE-010 #3919: node #115 TokenDelegate front end 0x2c68bb0 and its self-undelegation lock deadline.

Static only. The pinned ELF is read and 0x2c68bb0 is interpreted by tools/x86_115.py; it is never executed.
Re-derives every claim of README.md: the FDE extent, the relocation slots and call sites (including the three
other readers of the deadline slot 0x64e7e88), the 31557600.0 constant, and the decision table in vectors.tsv
over a scenario grid whose staking calls are recording stubs. Corruption controls must each change the table.
Without --write the derived table must equal vectors.tsv; --write regenerates it. Standard library only.

    python3 research/work-items/RE-010-node115-token-delegate-lock-deadline/verify.py [--write]
"""

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, Halt, Machine, decode_range, load_image,
)

VECTORS = HERE / "vectors.tsv"
OWNER, OWNER_END = 0x2C68BB0, 0x2C68E80
DROP, LOOKUP = 0x2C94F00, 0x243C970
DELEGATE, REGTIME, EXEMPT, DEADLINE = 0x3C34FD0, 0x3C3A0B0, 0x46F40B0, 0x3D66200
SLOTS = {0x64E7E70: DELEGATE, 0x64E7E78: REGTIME, 0x64E7E80: EXEMPT, 0x64E7E88: DEADLINE}
CALL_SITES = {0x2C68CDC: 0x64E7E70, 0x2C68D79: 0x64E7E78, 0x2C68DA5: 0x64E7E80, 0x2C68E40: 0x64E7E88}
SHARED_DEADLINE_SITES = (0x3C3CE4D, 0x3C3EB71, 0x3C3EBE4)   # manual unjail, both profile clocks
LOCK_CONSTANT, LOCK_BITS = 0x459058, 0x417E187E00000000      # 31557600.0 = 365.25 * 86400
WITNESS = {
    0x2C68BC4: "8b8680000000", 0x2C68BD1: "83f801", 0x2C68BF2: "7450", 0x2C68C4E: "b902000000",
    0x2C68C55: "b901000000", 0x2C68DB1: "e8ba3b7dff", 0x2C68DB9: "7473", 0x2C68E38: "f30f7e0518027ffd",
    0x2C68E4E: "0f9cc0", 0x2C68E5B: "0f92c0", 0x2C68E68: "0f82c6fdffff", 0x2C68E75: "0f85b9fdffff",
}
CONTROLS = (
    ("major_unsigned", 0x2C68E4F, 0x92),        # setl -> setb
    ("seconds_signed", 0x2C68E5C, 0x9C),        # setb -> setl
    ("nanos_inclusive", 0x2C68E69, 0x86),       # jb -> jbe
    ("exempt_inverted", 0x2C68DB9, 0x75),       # je -> jne
    ("delegate_mode_1", 0x2C68C4F, 0x01),       # mode immediate 2 -> 1
    ("zero_amount_allowed", 0x2C68BF2, 0x75),   # je -> jne
)

EX = HEAP_BASE + 0x1000
USER, OTHER, OUT, SETPTR = HEAP_BASE + 0x5000, HEAP_BASE + 0x5100, HEAP_BASE + 0x6000, HEAP_BASE + 0x7000
STAKING, CANARY, RECORD = EX + 0xD88, 0xA5, 0x70
USER_BYTES, OTHER_BYTES = bytes(range(0x31, 0x45)), bytes(range(0x61, 0x75))
REQUIREMENT = 777_000


def stamp(major, seconds, nanos):
    return struct.pack("<iII", major, seconds, nanos)


NOW = stamp(0x4000, 0x5000, 0x6000)
REG = stamp(0x3E00, 0x1234, 0x10)
DEADLINES = {
    "less_major": stamp(0x3FFF, 0xFFFFFFFF, 0xFFFFFFFF), "negative_major": stamp(-1, 0x5000, 0x6000),
    "less_seconds": stamp(0x4000, 0x4FFF, 0xFFFFFFFF), "less_nanos": stamp(0x4000, 0x5000, 0x5FFF),
    "equal": NOW, "greater_nanos": stamp(0x4000, 0x5000, 0x6001),
    "greater_seconds_high_bit": stamp(0x4000, 0x80000000, 0), "greater_major": stamp(0x4001, 0, 0),
}
BASE = dict(native=1, amount=500, undelegate=1, self=1, regtime=0x1A2, exempt=0, deadline="equal", delegate=0x1A2)
SCENARIOS = (
    ("native_0", dict(native=0)), ("native_2", dict(native=2)), ("zero_amount", dict(amount=0)),
    ("delegate_other", dict(undelegate=0, self=0)), ("delegate_self", dict(undelegate=0, self=1)),
    ("delegate_callee_10b", dict(undelegate=0, delegate=0x10B)),
    ("undelegate_other", dict(self=0)), ("unchecked_2", dict(undelegate=2)), ("unchecked_255", dict(undelegate=255)),
    ("self_regtime_95", dict(regtime=0x95)), ("self_exempt", dict(exempt=1)),
    # An exempt validator whose lock has expired: a set hit skips the deadline slot, so the floor stays.
    ("self_exempt_expired", dict(exempt=1, deadline="less_major")),
) + tuple(("self_" + name, dict(deadline=name)) for name in DEADLINES)
COLUMNS = ("scenario", "native", "amount", "undelegate", "self", "regtime", "exempt", "deadline", "delegate",
           "out_tag", "out_written", "out_record", "events")


class Failure(Exception):
    pass


def record_for(tag):
    body = ((tag * 11 + index) & 0xFF for index in range(2, RECORD))
    return tag.to_bytes(2, "little") + bytes(0x5A if byte == CANARY else byte for byte in body)


def who(data):
    return {USER_BYTES: "user", OTHER_BYTES: "other"}.get(bytes(data), "?")


def spans(offsets):
    if not offsets:
        return "-"
    parts, start, prev = [], offsets[0], offsets[0]
    for value in offsets[1:] + [None]:
        if value is not None and value == prev + 1:
            prev = value
            continue
        parts.append("%d" % start if start == prev else "%d-%d" % (start, prev))
        if value is not None:
            start = prev = value
    return ",".join(parts)


def run(image, statics, case, patches):
    m = Machine(image, patches)
    m.memory.reset()
    m.memory.statics.update(statics)
    mem, events, records = m.memory, [], {}
    mem.write(EX + 0x80, 4, case["native"])
    mem.put_bytes(EX + 0xB9A, b"\x03")
    mem.put_bytes(EX + 0x60, NOW)
    mem.write(EX + 0x1090, 8, REQUIREMENT)
    mem.put_bytes(USER, USER_BYTES)
    mem.put_bytes(OTHER, OTHER_BYTES)
    validator = USER if case["self"] else OTHER

    def regtime(mm):
        ok = mm.regs[RSI] == STAKING and mem.bytes_at(mm.regs[RDX], 20) == USER_BYTES
        events.append("regtime" if ok else "regtime!args")
        if case["regtime"] == 0x1A2:
            mem.write(mm.regs[RDI], 2, 0x1A2)
            mem.put_bytes(mm.regs[RDI] + 4, REG)
        else:
            records["regtime"] = record_for(case["regtime"])
            mem.put_bytes(mm.regs[RDI], records["regtime"])

    def exempt(mm):
        events.append("exempt:%d" % (mm.regs[RDI] & 0xFF))
        mm.regs[RAX] = SETPTR

    def lookup(mm):
        ok = mm.regs[RDI] == SETPTR and mem.bytes_at(mm.regs[RSI], 20) == USER_BYTES
        events.append("lookup" if ok else "lookup!args")
        mm.regs[RAX] = 0x1234 if case["exempt"] else 0

    def deadline(mm):
        given = "reg" if mem.bytes_at(mm.regs[RSI], 12) == REG else "?"
        events.append("deadline:%s:%#x" % (given, mm.xmm[0] & 0xFFFFFFFFFFFFFFFF))
        mem.put_bytes(mm.regs[RDI], DEADLINES[case["deadline"]])

    def delegate(mm):
        block = mem.bytes_at(mm.regs[RDX], 0x4D)
        mode, word8, amount = struct.unpack_from("<QQQ", block)
        events.append("delegate:%d:%d:%d:%s:%s:%d:%s%s" % (
            mode, word8, amount, who(block[0x24:0x38]), who(block[0x38:0x4C]), block[0x4C],
            "ok" if block[0x18:0x24] == NOW else "bad", "" if mm.regs[RSI] == STAKING else "!staking"))
        if case["delegate"] == 0x1A2:
            mem.write(mm.regs[RDI], 2, 0x1A2)
        else:
            records["delegate"] = record_for(case["delegate"])
            mem.put_bytes(mm.regs[RDI], records["delegate"])

    def drop(mm):
        tag = mem.read(mm.regs[RDI], 2)
        events.append("drop10a" if tag == 0x10A else "drop:%#x" % tag)

    m.calls = {DROP: drop, LOOKUP: lookup}
    m.slots = {REGTIME: regtime, EXEMPT: exempt, DEADLINE: deadline, DELEGATE: delegate}
    m.run(OWNER, {RDI: OUT, RSI: EX, RDX: USER, RCX: validator, R8: case["amount"], R9: case["undelegate"]})
    if m.regs[RAX] != OUT:
        raise Failure("%s returned %#x" % (case["scenario"], m.regs[RAX]))
    out = mem.bytes_at(OUT, RECORD)
    origin = next((name for name, data in records.items() if data == out), "-")
    return dict(out_tag="%#x" % int.from_bytes(out[:2], "little"),
                out_written=spans([i for i, b in enumerate(out) if b != CANARY]),
                out_record=origin, events=";".join(events) or "-")


def derive(image, statics, patches=None):
    rows = []
    for name, overrides in SCENARIOS:
        case = dict(BASE, **overrides, scenario=name)
        try:
            case.update(run(image, statics, case, patches or {}))
        except Halt as error:
            case.update(out_tag="halt", out_written="-", out_record="-", events=str(error))
        rows.append(case)
    lines = ["\t".join(COLUMNS)]
    for row in rows:
        lines.append("\t".join("%#x" % row[c] if c in ("native", "regtime", "delegate") else str(row[c])
                               for c in COLUMNS))
    return "\n".join(lines) + "\n"


def check_static(image):
    if image.exact_fde(OWNER) != (OWNER, OWNER_END):
        raise Failure("FDE %#x does not end at %#x" % (OWNER, OWNER_END))
    rows = {row.va: row for row in decode_range(image, OWNER, OWNER_END)}
    for va, raw in WITNESS.items():
        if va not in rows or rows[va].data.hex() != raw:
            raise Failure("instruction bytes at %#x differ from %s" % (va, raw))
    relative = image.relative()
    for slot, target in SLOTS.items():
        if relative.get(slot) != target:
            raise Failure("slot %#x relocates to %s" % (slot, relative.get(slot)))
    for va, slot in CALL_SITES.items():
        row = rows[va]
        if row.op != "calli" or row.next + struct.unpack_from("<i", row.data, 2)[0] != slot:
            raise Failure("call site %#x does not read slot %#x" % (va, slot))
    for va in SHARED_DEADLINE_SITES:
        start, end = image.fde(va)
        site = {row.va: row for row in decode_range(image, start, end)}.get(va)
        if site is None or site.op != "calli" or site.next + struct.unpack_from("<i", site.data, 2)[0] != 0x64E7E88:
            raise Failure("%#x does not read the deadline slot" % va)
    load = rows[0x2C68E38]
    if load.next + struct.unpack_from("<i", load.data, 4)[0] != LOCK_CONSTANT:
        raise Failure("lock constant address")
    bits = struct.unpack_from("<Q", image.blob, image.offset(LOCK_CONSTANT))[0]
    if bits != LOCK_BITS or struct.unpack("<d", struct.pack("<Q", bits))[0] != 365.25 * 86400:
        raise Failure("lock constant %#x" % bits)
    calls = sorted(va for va, row in rows.items() if row.op in ("call", "calli"))
    if calls != [0x2C68BEA, 0x2C68CDC, 0x2C68D79, 0x2C68DA5, 0x2C68DB1, 0x2C68E40]:
        raise Failure("call census changed: %s" % [hex(va) for va in calls])
    return len(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    count = check_static(image)
    statics = {slot: target for slot, target in SLOTS.items()}
    text = derive(image, statics)
    if "\thalt\t" in text:
        raise Failure("a baseline scenario halted")
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise Failure("vectors.tsv differs from the derived table")
    for name, va, value in CONTROLS:
        mutated = derive(image, statics, {va: value})
        changed = sum(1 for a, b in zip(text.splitlines(), mutated.splitlines()) if a != b)
        if not changed:
            raise Failure("control %s left the table unchanged" % name)
        print("control %-20s %#x -> %#04x: %d rows changed" % (name, va, value, changed))
    print("target %s" % SHA256)
    print("owner %#x..%#x %d instructions; deadline slot shared with %s" % (
        OWNER, OWNER_END, count, ", ".join("%#x" % va for va in SHARED_DEADLINE_SITES)))
    print("scenarios %d, controls detected %d/%d" % (len(SCENARIOS), len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
