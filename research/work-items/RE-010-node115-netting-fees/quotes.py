#!/usr/bin/env python3
"""Interpret #115 fee record writes for the absent-builder netting path."""
import argparse
import hashlib
import random
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import risk_position_update115 as cpu

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BODY = 0x3c15ba0
DISCOUNT = 0x3c17390
REWARD = 0x3c15810
SLOTS = {0x64e6da8: DISCOUNT, 0x64e9640: REWARD, 0x64e4ea8: 0x4524e40}
TRACKER, INPUT, OUTPUT, USER, REF, TIERS, VOLUME = (
    cpu.HEAP_BASE + i * 0x200 for i in range(7)
)
TIERS_DATA = [(0.5, 0.125), (1., 0.25), (2., 0.375)]
MAX = (1 << 64) - 1


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def cases():
    rng = random.Random(0x3c15ba0)
    pick = rng.choice
    for i in range(1536):
        user = pick([6] * 20 + [0xff, 0xfe])
        ref = pick([7, 7, 7, 0, 0xfe, 0xff])
        notional = pick([0, 1, 9, 20, 123456789, 1 << 53, (1 << 63)-2,
                         rng.randrange(1 << 63), rng.randrange(100_000_000)])
        upper = pick([(0x9502f8+1) << 8, (0x2e90edc+1) << 11])
        volume = pick([0, MAX, upper-1, upper, upper+1, rng.randrange(upper)])
        rates = [0., 0.00025, 0.0001, -0.0002, 0.125, -0.25, 1., 1e30,
                 -1e30, 1e308, 1e-300, rng.uniform(-0.0004, 0.0005)]
        level = [0., 0.5, 0.75, 1., 2., 3.]
        yield (user, ref, notional, volume, i % 2, (i // 2) % 4, (i // 8) % 3,
               pick(rates), pick(rates), pick(rates), pick(rates),
               pick(level), pick(level), pick([0., 0.5, 1., 1.5]),
               pick([0., 0.05, 0.25, 1.]), pick([0., 0.125, 0.2, 1.]),
               pick([0., 0.1, 0.5, 1., 1.5, 5.]), pick([0, 1]))


def reference(m, case):
    (user, ref, ntl, volume, cross, mode, custom, x, y, tx, ty,
     level, other, factor, discount, keep, scale, reduced) = case
    user_key, other_key = bytes([user])*20, bytes([ref])*20
    memory = m.memory
    memory.reset(0x1000)
    memory.put_bytes(TRACKER, bytes(0x200))
    memory.put_bytes(USER, bytes(0x100))
    memory.put_bytes(REF, bytes(0x100))
    memory.put_bytes(INPUT, bytes(0x40))

    def pack(addr, fmt, *values):
        memory.put_bytes(addr, struct.pack('<'+fmt, *values))

    # The two map keys are a boundary. All row loads, comparisons and
    # volume folds remain inside the interpreted functions.
    def lookup(machine):
        check(machine.regs[cpu.RDI] == TRACKER+0xb0, 'wrong table')
        key = memory.bytes_at(machine.regs[cpu.RSI], 20)
        check(key == user_key or (ref and key == other_key), 'wrong key')
        machine.regs[cpu.RAX] = USER if key == user_key else REF

    m.calls[0x4716f00] = lookup
    pack(TRACKER+0x38, 'QQ', TIERS, len(TIERS_DATA))
    for index, pair in enumerate(TIERS_DATA):
        pack(TIERS + 16*index, 'dd', *pair)
    pack(TRACKER+0x68, 'dd', x, y)
    pack(TRACKER+0x88, 'dd', discount, keep)
    pack(USER, 'Qdd', int(custom != 0), x, y)
    pack(USER+0x28, 'd', level)
    pack(USER+0x50, 'dd', tx, ty)
    pack(USER+0x70, 'Qd', int(custom == 2), factor)
    # One 56-byte ring row. At MAX add a second row to force saturation.
    pack(USER+0xa0, 'QQQQ', 2, VOLUME, 0, 1 + int(volume == MAX))
    pack(VOLUME+8, 'Q', volume)
    pack(VOLUME+0x40, 'Q', 1)
    pack(USER+0xc4, 'B20s', int(bool(ref)), other_key)
    pack(REF, 'I', 1)
    pack(REF+0x28, 'd', other)
    pack(INPUT, 'QdQqQ20sBB', 1, scale, reduced, ntl, 0, user_key, cross, mode)
    m.run(BODY, {cpu.RDI: OUTPUT, cpu.RSI: TRACKER, cpu.RDX: INPUT})
    check(m.regs[cpu.RAX] == OUTPUT, 'wrong return')
    check(memory.read(OUTPUT+0x28, 8) == (1 << 63), 'builder')
    has = memory.read(OUTPUT, 8)
    check(has in [0, 1], 'referral tag')
    if has:
        check(ref and memory.bytes_at(OUTPUT+16, 20) == other_key, 'referral address')
    reward = memory.read(OUTPUT+8, 8) if has else 0
    fields = struct.unpack('<QQQqq', memory.bytes_at(OUTPUT+0x60, 40))
    return (*fields, has, reward)


def controls(image, outputs):
    # Change one operand or operation, leaving the authenticated file untouched.
    # Each mutation must change a returned field on the very same input.
    for address, original, changed in [
        (0x3c15ced, 0, 1),         # cross selector
        (0x3c15d13, 0x5f, 0x5d), # max to min
        (0x3c15d4e, 0x5d, 0x5f), # min to max on the rebate path
        (0x3c15e9c, 0x5c, 0x58), # add old and active rates
        (0x3c16186, 0x50, 0x58), # cross trial lane
        (0x3c15c98, 0x58, 0x50), # add trial lane
        (0x3c16372, 0x59, 0x58), # scale referral
        (0x3c16411, 0x5e, 0x59), # apportion fee
        (0x3c16483, 0x29, 0x01), # residual subtraction
        (0x3c17567, 0xf8, 0xf7), # lower discount ceiling by one bucket
        (0x3c15a18, 0xdc, 0xdb), # lower reward ceiling by one bucket
        (0x3c15b84, 0x5c, 0x58), # difference of stake discounts
        (0x3c15b88, 0x59, 0x58), # scale by tail
    ]:
        check(image.blob[image.offset(address)] == original, hex(address))
        m = cpu.Machine(image, {address: changed})
        m.real = {DISCOUNT, REWARD}
        m.memory.statics.update(SLOTS)
        m.slots[0x4524e40] = lambda m: None
        for i, case in enumerate(cases()):
            if reference(m, case) != outputs[i]:
                print('detected', hex(address), 'on case', i)
                break
        else:
            raise ValueError(f'undetected operation {address:#x}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = cpu.load_image(expected=SHA)
    machine = cpu.Machine(image)
    for slot, target in SLOTS.items():
        check(image.relative()[slot] == target, 'relocation')
        machine.memory.statics[slot] = target
    machine.real = {DISCOUNT, REWARD}
    reports = []
    machine.slots[0x4524e40] = lambda m: reports.append(m.regs[cpu.RSI])
    outputs, records = [], []
    for case in cases():
        observed = reference(machine, case)
        records.append(observed)
        outputs.append(' '.join(map(str, (*case, *observed)))+'\n')
    for address in (BODY, DISCOUNT, REWARD):
        start, end = image.exact_fde(address)
        rows = cpu.decode_range(image, start, end)
        count = sum(row.va in machine.seen for row in rows)
        print(hex(start), hex(end), count, 'of', len(rows), 'instructions visited')
    print(SHA, len(outputs), 'quotes', machine.steps, 'steps', len(reports), 'reports')
    data = ''.join(outputs).encode()
    path = HERE / 'quotes.tsv'
    if args.write:
        path.write_bytes(data)
    check(path.read_bytes() == data, 'fee fixture drift')
    print(hashlib.sha256(data).hexdigest(), path.name)
    controls(image, records)


if __name__ == '__main__':
    main()

