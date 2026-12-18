#!/usr/bin/env python3
"""Interpret #115 direct fee quotes with an optional empty-share builder."""
import argparse
from dataclasses import astuple, dataclass
import hashlib
import random
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import risk_position_update115 as cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY, BUILDER_REWARD = 0x3c15ba0, 0x3c154d0
DISCOUNT, REFERRAL_REWARD, VOLUME_ITER = 0x3c17390, 0x3c15810, 0x4561f70
SLOTS = {
    0x64e6da8: DISCOUNT,
    0x64e9638: BUILDER_REWARD,
    0x64e9640: REFERRAL_REWARD,
    0x64e4ea8: 0x4524e40,
}
TRACKER, INPUT, OUTPUT, USER, REF, TIERS, VOLUME, BUILDER_USER, BUILDER = (
    cpu.HEAP_BASE + i * 0x200 for i in range(9)
)
TIERS_DATA = [(0.5, 0.125), (1., 0.25), (2., 0.375)]
LIMIT, MAX = 1 << 63, (1 << 64) - 1


def check(ok, message):
    if not ok:
        raise ValueError(message)


@dataclass(frozen=True)
class Fixture:
    user: int = 6
    ref: int = 7
    notional: int = 10_000_000
    volume: int = 40_000
    cross: int = 1
    mode: int = 0
    custom: int = 2
    x: float = 0.00025
    y: float = 0.0001
    tx: float = 0.00025
    ty: float = 0.0001
    level: float = 0.
    other: float = 1.
    factor: float = 1.
    discount: float = 0.05
    keep: float = 0.2
    scale: float = 0.
    reduced: int = 0
    present: int = 0
    fee: int = 0
    builder_level: float = 1.


def cases():
    # Directed cases name every builder branch and the conversion boundaries.
    directed = [
        Fixture(),
        Fixture(present=1),
        Fixture(present=1, fee=10),
        Fixture(present=1, fee=10, builder_level=0.),
        Fixture(present=1, fee=10, builder_level=0., ref=0),
        Fixture(present=1, fee=10, mode=1),
        Fixture(present=1, fee=10, x=0., y=0.),
        Fixture(present=1, fee=10, x=-0.0002, y=0.),
        Fixture(x=0., y=0.),
        Fixture(present=1, fee=10, x=0., y=0., custom=0),
        Fixture(present=1, fee=10, x=-0.0002, y=0., custom=0),
        Fixture(present=1, fee=MAX, notional=LIMIT-2, x=1., y=0.),
        Fixture(present=1, fee=MAX, notional=0, x=0., y=0.),
        Fixture(present=1, fee=49_999, notional=1),
        Fixture(present=1, fee=50_000, notional=1),
        Fixture(present=1, fee=100_000, notional=1),
        Fixture(present=1, fee=100_001, notional=1),
        Fixture(present=1, fee=1, notional=1 << 53),
        Fixture(present=1, fee=MAX, notional=LIMIT-2),
        Fixture(present=1, fee=10, builder_level=0.5),
        Fixture(present=1, fee=10, builder_level=2.),
        Fixture(present=1, fee=10, factor=0.),
        Fixture(present=1, fee=10, level=2., builder_level=1.),
        Fixture(present=1, fee=10, builder_level=0., keep=0.),
        Fixture(present=1, fee=10, x=1e308, y=0.),
        Fixture(present=1, fee=10, x=-1e308, y=0.),
        Fixture(present=1, fee=10, x=1e-300, y=0.),
        Fixture(present=1, fee=10, scale=2., x=-0.0002, y=0.),
        Fixture(present=1, fee=10, scale=0.5, reduced=1),
        Fixture(present=1, fee=10, custom=0),
        Fixture(present=1, fee=10, custom=1),
        Fixture(present=1, fee=10, cross=0),
    ]
    yield from directed
    rng = random.Random(0x3c154d0)
    pick = rng.choice
    rates = [0., 0.00025, 0.0001, -0.0002, 0.125, -0.25, 1.,
             1e-300, 1e308, -1e308]
    levels = [0., 0.5, 0.75, 1., 2., 3.]
    for _ in range(768-len(directed)):
        yield Fixture(
            user=pick([6] * 12 + [0xfe, 0xff]),
            ref=pick([0, 7, 7, 7, 0xfe, 0xff]),
            notional=pick([0, 1, 9, 20, 100_000, 10_000_000, 1 << 53,
                           LIMIT-2, rng.randrange(LIMIT)]),
            volume=pick([0, MAX, (0x9502f8+1) << 8, (0x2e90edc+1) << 11,
                         rng.randrange(1 << 32)]),
            cross=pick([0, 1]), mode=pick([0, 1]), custom=pick([0, 1, 2]),
            x=pick(rates), y=pick(rates), tx=pick(rates), ty=pick(rates),
            level=pick(levels), other=pick(levels),
            factor=pick([0., 0.1, 0.5, 1., 1.5]),
            discount=pick([0., 0.05, 0.25, 1.]),
            keep=pick([0., 0.125, 0.2, 1.]),
            scale=pick([0., 0.1, 0.5, 1., 2., 5.]), reduced=pick([0, 1]),
            present=pick([0, 1, 1, 1, 1]),
            fee=pick([0, 1, 10, 49_999, 50_000, 100_000, 100_001, MAX,
                      rng.randrange(1_000_000)]),
            builder_level=pick(levels),
        )


def reference(machine, case):
    user_key, ref_key, builder_key = (bytes([v])*20 for v in (case.user, case.ref, 8))
    memory = machine.memory
    memory.reset(0x1400)
    for address, size in [(TRACKER, 0x200), (USER, 0x100), (REF, 0x100),
                          (BUILDER_USER, 0x100), (INPUT, 0x40), (BUILDER, 0x40)]:
        memory.put_bytes(address, bytes(size))

    def pack(address, fmt, *values):
        memory.put_bytes(address, struct.pack("<"+fmt, *values))

    def lookup(current):
        check(current.regs[cpu.RDI] == TRACKER+0xb0, "wrong table")
        key = memory.bytes_at(current.regs[cpu.RSI], 20)
        rows = {user_key: USER, builder_key: BUILDER_USER}
        if case.ref:
            rows[ref_key] = REF
        check(key in rows, "wrong key")
        current.regs[cpu.RAX] = rows[key]

    machine.calls[0x4716f00] = lookup
    pack(TRACKER+0x38, "QQ", TIERS, len(TIERS_DATA))
    for index, pair in enumerate(TIERS_DATA):
        pack(TIERS+16*index, "dd", *pair)
    pack(TRACKER+0x68, "dd", case.x, case.y)
    pack(TRACKER+0x88, "dd", case.discount, case.keep)
    pack(USER, "Qdd", int(case.custom != 0), case.x, case.y)
    pack(USER+0x28, "d", case.level)
    pack(USER+0x50, "dd", case.tx, case.ty)
    pack(USER+0x70, "Qd", int(case.custom == 2), case.factor)
    pack(USER+0xa0, "QQQQ", 2, VOLUME, 0, 1+int(case.volume == MAX))
    pack(VOLUME+8, "Q", case.volume)
    pack(VOLUME+0x40, "Q", 1)
    pack(USER+0xc4, "B20s", int(bool(case.ref)), ref_key)
    pack(REF, "I", 1)
    pack(REF+0x28, "d", case.other)
    pack(BUILDER_USER, "I", 1)
    pack(BUILDER_USER+0x28, "d", case.builder_level)
    pack(INPUT, "QdQqQ20sBB", 1, case.scale, case.reduced, case.notional,
         BUILDER if case.present else 0, user_key, case.cross, case.mode)
    if case.present:
        # Empty share list: cap=0, ptr=8, len=0. The fee and address follow.
        pack(BUILDER, "QQQQ20s", 0, 8, 0, case.fee, builder_key)
    machine.run(BODY, {cpu.RDI: OUTPUT, cpu.RSI: TRACKER, cpu.RDX: INPUT})
    check(machine.regs[cpu.RAX] == OUTPUT, "wrong return")
    present = memory.read(OUTPUT+0x28, 8) != LIMIT
    check(present == bool(case.present), "builder presence")
    if present:
        check(memory.read(OUTPUT+0x28, 8) == 0, "empty builder shares")
        check(memory.read(OUTPUT+0x38, 8) == 0, "empty builder share capacity")
        check(memory.bytes_at(OUTPUT+0x48, 20) == builder_key, "builder address")
    has = memory.read(OUTPUT, 8)
    check(has in (0, 1), "referral tag")
    if has:
        check(case.ref and memory.bytes_at(OUTPUT+16, 20) == ref_key, "referral address")
    referral = memory.read(OUTPUT+8, 8) if has else 0
    fields = struct.unpack("<QQQqq", memory.bytes_at(OUTPUT+0x60, 40))
    amount = memory.read(OUTPUT+0x40, 8) if present else "-"
    return (*fields, has, referral, int(present), amount)


def authenticate(image):
    expected = {BODY: 0x3c16675, BUILDER_REWARD: 0x3c15802,
                DISCOUNT: 0x3c17590, REFERRAL_REWARD: 0x3c15b93, VOLUME_ITER: 0x4561fd6}
    for address, end in expected.items():
        start, actual_end = image.exact_fde(address)
        check((start, actual_end) == (address, end), f"FDE {address:#x}")
        raw = image.blob[image.offset(start):image.offset(start)+end-start]
        print(hex(start), hex(end), len(raw), hashlib.sha256(raw).hexdigest())
    relative = image.relative()
    for slot, target in SLOTS.items():
        check(relative[slot] == target, f"slot {slot:#x}")
    for pc, slot in [(0x3c160c5, 0x64e9638), (0x3c16362, 0x64e9640)]:
        raw = image.blob[image.offset(pc):image.offset(pc)+6]
        check(raw[:2] == b"\xff\x15" and pc+6+struct.unpack("<i", raw[2:])[0] == slot,
              f"call edge {pc:#x}")
    for address, value in [(0x459510, 100000.), (0x459010, float("inf")),
                           (0x459360, float(2**63)), (0x459808, -float(2**63))]:
        raw = image.blob[image.offset(address):image.offset(address)+8]
        check(raw == struct.pack("<d", value), f"constant {address:#x}")


def controls(image, tasks, outputs):
    edits = [
        (0x3c15f50, 0x5e, 0x59),       # multiply instead of divide builder units
        (0x3c15f58, 0x59, 0x58),       # add rather than multiply by notional
        (0x3c154d2, 0x74, 0x75),       # invert nonzero-mode early return
        (0x3c157ee, 0x5c, 0x58),       # add builder and user discounts
        (0x3c157f2, 0x5f, 0x5d),       # minimum instead of positive-part maximum
        (0x3c157f6, 0x59, 0x58),       # add rather than apply the user factor
        (0x3c16293, 0x7e, 0x7f),       # invert positive reward displacement
        (0x3c16299, 0x29, 0x01),       # add reward to the distributable balance
        (0x3c162a1, 0x01, 0x29),       # subtract reward from builder amount
        (0x459517, 0x40, 0x41),        # corrupt the 100000 conversion constant
    ]
    for address, original, replacement in edits:
        check(image.blob[image.offset(address)] == original, f"source {address:#x}")
        machine = cpu.Machine(image, {address: replacement})
        machine.real = {DISCOUNT, REFERRAL_REWARD, BUILDER_REWARD, VOLUME_ITER}
        machine.memory.statics.update(SLOTS)
        if address == 0x459517:
            raw = bytearray(struct.pack("<d", 100000.))
            raw[7] = replacement
            machine.memory.statics[0x459510] = int.from_bytes(raw, "little")
        machine.slots[0x4524e40] = lambda current: None
        for index, case in enumerate(tasks):
            if reference(machine, case) != outputs[index]:
                print("detected", hex(address), "on case", index)
                break
        else:
            raise ValueError(f"undetected mutation {address:#x}")
    machine = cpu.Machine(image)
    machine.real = {DISCOUNT, REFERRAL_REWARD, BUILDER_REWARD, VOLUME_ITER}
    machine.memory.statics.update(SLOTS)
    machine.memory.statics[0x64e9638] = REFERRAL_REWARD
    machine.slots[0x4524e40] = lambda current: None
    for index, case in enumerate(tasks):
        if reference(machine, case) != outputs[index]:
            print("detected slot 0x64e9638 on case", index)
            break
    else:
        raise ValueError("undetected builder reward slot mutation")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = cpu.load_image(expected=SHA)
    authenticate(image)
    machine = cpu.Machine(image)
    machine.real = {DISCOUNT, REFERRAL_REWARD, BUILDER_REWARD, VOLUME_ITER}
    machine.memory.statics.update(SLOTS)
    reports = []
    machine.slots[0x4524e40] = lambda current: reports.append(current.regs[cpu.RSI])
    tasks = list(cases())
    records = [reference(machine, case) for case in tasks]
    # Cases 0/1 differ only by builder presence. The same 593 units move
    # from referral to builder without changing debit or distribution.
    check(records[0][0] == records[1][0], "builder reward changed debit")
    check(records[0][3:5] == records[1][3:5], "builder reward changed split")
    check(records[0][5] == 1 and records[1][5] == 0, "referral displacement")
    check(records[0][6] == records[1][8] == 593, "displaced amount")
    check(records[2][0] - records[1][0] == 1000, "explicit charge debit")
    check(records[2][8] - records[1][8] == 1000, "explicit builder amount")
    check(records[3][5] == 1 and records[3][6] == 593, "zero reward referral")
    rows = [" ".join(map(str, (*astuple(case), *observed)))+"\n"
            for case, observed in zip(tasks, records, strict=True)]
    for address in (BODY, BUILDER_REWARD, DISCOUNT, REFERRAL_REWARD, VOLUME_ITER):
        start, end = image.exact_fde(address)
        decoded = cpu.decode_range(image, start, end)
        visited = sum(row.va in machine.seen for row in decoded)
        print(hex(start), visited, "of", len(decoded), "instructions visited")
    print(SHA, len(rows), "quotes", machine.steps, "steps", len(reports), "reports")
    data = "".join(rows).encode()
    path = HERE / "builder_quotes.tsv"
    if args.write:
        path.write_bytes(data)
    check(path.read_bytes() == data, "builder fee fixture drift")
    print(hashlib.sha256(data).hexdigest(), path.name)
    controls(image, tasks, records)


if __name__ == "__main__":
    main()
