#!/usr/bin/env python3
"""Interpret #115 preparation, sweep, routing and restoration on detached rows."""
import argparse
import hashlib
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import risk_position_update115 as cpu
from risk_position_update115 import RDI, RSI, RDX, RCX, R8, R9, RSP, RAX

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PRE, SWEEP, BEFORE, AFTER, MOVE, RISK = (
    0x2a88af0, 0x2a84e60, 0x2a84990, 0x2a88380, 0x2a83ef0, 0x447c3b0
)
REAL = {0x2a83e50, SWEEP, BEFORE, AFTER, MOVE, RISK, 0x22b2120, 0x22b2450, 0x4556410,
        0x45584b0, 0x455b7b0, 0x369b360, 0x421a520}
SLOTS = {0x64e7178: RISK, 0x64e7180: 0x369b360, 0x64e6d20: 0x3beb980,
         0x64e5ae8: 0x421a520, 0x64e4ea8: 0x4524e40, 0x64df480: 0x6355830,
         0x64df4a0: 0x635de30, 0x64e7188: 0x5962380, 0x64e6120: 0x43bbcd0,
         0x64df6e8: 0x141e3a0}
EX, DEX, USER, OUT, TAG, COUNTS, SPOT, COINS, BLP, BUSER, NESTED, ROWS, DATA, BUF = (
    cpu.HEAP_BASE + 0x1000 * i for i in range(14)
)
MAX = (1 << 64)-1
KEY = bytes([1])*20
EXEMPT = bytes.fromhex('010461c14e146ac35fe42271bdc1134ee31c703a')


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def cases():
    rng = random.Random(PRE)
    pick = rng.choice
    for i in range(768):
        yield (i % 3, (i // 3) % 2, (i // 6) % 8, (i // 48) % 4,
               i % 11 == 0, i % 19 == 0, i % 7 == 0, i % 13 == 0,
               pick([0, 99, 100, 101, 199, 10000, 123456, 1000000]),
               pick([0, 1, 100, 999, 50000]), pick([-1, 0, 2, 100, 999]),
               pick([-5, 0, 1, 999]), *(pick([-(1 << 63), -150, -1, 0, 1, 110, 550]) for _ in range(3)),
               pick([0, 1, 99]), pick([0, 3, 100, (1 << 63)-1]), pick([0, 1, 3, 7]), int(i >= 384 and i % 3 != 0))


def reference(m, case):
    (arm, four, tokens, halves, is_vault, exempt, fail, saturated, total, hold,
     cap, used, x, y, z, required, base, positions, token) = case
    key = EXEMPT if exempt else KEY
    mem = m.memory
    mem.reset(0x10000)
    mem.put_bytes(EX, bytes(0xd000))
    read, write = mem.read, mem.write
    trace = []
    alloc = BUF

    def pack(addr, fmt, *values):
        mem.put_bytes(addr, struct.pack('<'+fmt, *values))

    def user(addr):
        check(mem.bytes_at(addr, 20) == key, 'user')

    def allocate(n):
        nonlocal alloc
        old = alloc
        alloc += (n+15) & -16
        check(alloc <= BUF+0x3000, 'allocation')
        return old

    def malloc(cpu):
        cpu.regs[RAX] = allocate(cpu.regs[RDI])

    def grow(cpu):
        p = cpu.regs[RDI]
        check(read(p, 8) == 0, 'grow')
        pack(p, 'QQ', 4, allocate(32))

    # The map helpers only expose the index-vector for group 2.
    def group(cpu):
        r = cpu.regs
        p = r[RSI]
        check(r[RDX] == 2, 'group')
        if read(p, 8) == 0:
            row = allocate(32)
            pack(p, 'QQQQ', 1, row, 0, 1)
            pack(row, 'QQQQ', 2, 4, allocate(32), 0)
        pack(r[RDI], 'Q', read(p+8, 8)+8)

    def dex_index(p):
        i, rem = divmod(p-DEX, 0x510)
        check(0 <= i < 3 and rem == 0, 'dex')
        return i

    def account(cpu):
        user(cpu.regs[RSI])
        i = dex_index(cpu.regs[RDI]-0x60)
        cpu.regs[RAX] = ROWS+0x100*i
        trace.append(f'r{i}')

    def margin(cpu):
        r = cpu.regs
        i, rem = divmod(r[RSI]-ROWS, 0x100)
        check(rem == 0 and 0 <= i < 3 and r[RCX] == 4 and r[R8] == i % 2, 'margin')
        pack(r[RDI], 'qq', (x,y,z)[i], required)

    def baseline(cpu):
        user(cpu.regs[RSI])
        dex_index(cpu.regs[RDI]-0xa8)
        cpu.regs[RAX] = DATA

    def vault(cpu):
        user(cpu.regs[RSI])
        check(cpu.regs[RDI] == EX+0xa18, 'vault map')
        cpu.regs[RAX] = int(not is_vault)

    def spot(cpu):
        user(cpu.regs[RSI])
        check(cpu.regs[RDI] == EX+0x3f0, 'spot')
        cpu.regs[RAX] = SPOT

    def adjust(cpu):
        r = cpu.regs
        user(r[RDX])
        check(r[RSI] == EX and r[R9] == 0, 'BLP')
        check((read(r[RSP]+16,1), read(r[RSP]+24,1)) == (2,3), 'flags')
        trace.append(f'b{r[RCX]}.{r[R8]}')
        pack(r[RDI], 'H', 0xf1 if fail else 0x1a2)

    def inline(cpu):
        r = cpu.regs
        p = r[RDX]
        check(r[RSI] == EX+0x670 and read(p+0x60, 2) == 0x302, 'inline')
        user(p+0x4c)
        trace.append(f'b{read(p+0x30, 8)}.{read(p+0x10, 8)}')
        # A rejected BLP step or an empty success both skip settlement.
        pack(r[RDI], 'QB', 3 if fail else 2, 0)

    def lookup(cpu):
        r = cpu.regs
        check(r[RDI] == EX+0x6f8, 'BLP user map')
        user(r[RSI])
        r[RAX] = r[RDX] = 0
        cpu.keep_rdx = True

    def transfer(cpu):
        r = cpu.regs
        user(r[RCX])
        check(r[RSI] == EX and r[R8] in (0, 1), 'transfer')
        trace.append(f't{r[RDX]}.{r[R8]}.{r[R9]}')
        pack(r[RDI], 'H', 0x156 if fail else 0x1a2)

    def drop(cpu):
        pass

    m.calls = {0x2b6e540: drop, 0x26f7eb0: drop, 0x26f6ff0: lambda m: m.regs.__setitem__(RAX, COUNTS),
               0x24cd450: vault, 0x4716cc0: spot, 0x2a82ea0: transfer,
               0x4716be0: account, 0x47171f0: baseline, 0x2a8bc40: adjust,
               0x44e0810: drop, 0x2aae850: drop, 0x2761fe0: inline, 0x4555250: lookup,
               0x2dba5e0: group, 0x2422040: lambda m: m.regs.__setitem__(RAX, read(m.regs[RDI], 8)),
               0x2dc4cf0: lambda m: write(m.regs[RDI], 8, 1 << 63)}
    m.slots = {0x3beb980: margin, 0x4524e40: drop, 0x6355830: malloc, 0x635de30: drop,
               0x5962380: grow, 0x43bbcd0: grow, 0x141e3a0: lambda m: mem.put_bytes(m.regs[RDI], bytes(24))}
    m.memory.statics[0x64df508] = 0x64df508
    m.slots[0x64df508] = lambda m: mem.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
    m.memory.statics.update({0x64fdaf8: 0, 0x64fd9a8: 0, 0x64fb8e8: 0})
    mem.put_bytes(USER, key)
    pack(EX+0x9c8, "Q", DATA+0x100)
    mem.put_bytes(DATA+0x100, bytes([255])*16)
    pack(EX+0x7c8, 'QQ', DEX, 3)
    pack(EX+0xab0, 'Q', MAX-1 if saturated else 7)
    pack(COUNTS+0x38, 'Q', MAX if saturated else 3)
    pack(DATA+0x48, 'q', base)
    pack(SPOT, 'QQQQ', 2, COINS, 0, 2)
    pack(EX+0x3f0, 'QQQ', 1, SPOT, 1)
    mem.put_bytes(SPOT+0x58, key)
    pack(EX+0x6c8, 'QQQQ', 2, BLP, 0, 2 if tokens else 0)
    pack(EX+0x6f8, 'QQQQ', 1, BUSER, 0, 1)
    pack(BUSER+0x18, 'QQQQ', 2, NESTED, 0, 2)
    for i in range(2):
        pack(COINS+32*i, 'QQQ', i, total, hold)
        pack(BLP+184*i, 'Q', i if tokens <= 4 else i+1)
        pack(BLP+184*i+0x50, 'Q', (tokens >> i) & 1)
        pack(NESTED+40*i, 'QQQQQ', i, 0, halves & 1, 0, halves >> 1)
    for i in range(3):
        p = DEX+i*0x510
        pack(p+0x50, 'QQ', i, i % 2)
        pack(p+0x378, 'Q', 1 << 63 if cap < 0 else 0)
        pack(p+0x488, 'q', cap)
        pack(p+0x4a8, 'q', used)
        pack(p+0x509, 'B', i % 2)
        pack(ROWS+i*0x100+0x20, 'Q', (positions >> i) & 1)
    pack(TAG, 'Q', 2 if arm == 2 else 0)
    m.run(PRE, {RDI: EX, RSI: USER, RDX: token, RCX: int(arm == 0), R8: token, R9: TAG}, (four,))
    trace.append('inner')
    if four:
        m.run(AFTER, {RDI: EX, RSI: USER, RDX: token, RCX: int(arm == 0), R8: token})
    else:
        m.run(MOVE, {RDI: OUT, RSI: EX, RDX: USER, RCX: token, R8: int(arm == 0), R9: token}, (0, 0, 0, 0))
    return (read(EX+0xab0, 8), read(COUNTS+0x38, 8), ','.join(trace))


def controls(image, observed):
    # One change at a time in the Python instruction reader. Only a
    # different trace or counter counts. Interpreter faults fail the run.
    for address, old, new in [
        (0x2a83f1d, 0xc0, 0xc8),  # global attempt direction
        (0x2a83f72, 0xc1, 0xc9),  # per-user attempt direction
        (0x2a843cc, 2, 1),         # free spot pre-shift
        (0x2a843e0, 2, 3),         # quotient shift
        (0x2a84217, 0x29, 0x01),  # cap plus utilization
        (0x2a843e6, 0x42, 0x43),  # larger capacity instead
        (0x2a84405, 0x43, 0x42),  # requested amount bound
        (0x2a84468, 1, 0),          # direction
        (0x2a84d26, 3, 1),          # tag-zero mode
        (0x2a884da, 2, 3),          # initial restore mode
        (0x2a885b2, 1, 2),          # second restore mode
        (0x2a85d83, 1, 0),          # positions omitted
        (0x2a85e2e, 1, 0),          # per-group guard
        (0x447c43e, 0x29, 0x01),  # additional margin
        (0x447c57f, 0x29, 0x01),  # baseline sign
        (0x447c48b, 0x59, 0x58),  # baseline operation
        (0x447c589, 0x95, 0x94),  # positions inverted
        (0x369b5ce, 1, 0),          # balance half
        (0x22b2205, 0x50, 0x48),  # BLP filter
        (0x2a88b67, 1, 0),          # all-token sweep
    ]:
        check(image.blob[image.offset(address)] == old, hex(address))
        machine = cpu.Machine(image, {address: new})
        machine.real = REAL
        machine.memory.statics.update(SLOTS)
        for i, case in enumerate(cases()):
            if reference(machine, tuple(map(int, case))) != observed[i]:
                print('detected', hex(address), 'on case', i)
                break
        else:
            raise ValueError(f'undetected operation {address:#x}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = cpu.load_image(expected=SHA)
    relative = image.relative()
    check(all(relative[k] == v for k,v in SLOTS.items()), 'slot')
    slot = [(kind, add, symbol) for at, kind, add, symbol in image.relocations()
            if at == 0x64df508]
    check(slot == [(6, 0, 7)], 'import slot')
    name = struct.unpack_from('<I', image.blob, image.named['.dynsym']['offset']+7*24)[0]
    at = image.named['.dynstr']['offset'] + name
    check(image.blob[at:at+7] == b'memcpy\x00', 'copy hook')
    m = cpu.Machine(image)
    m.real = REAL
    m.memory.statics.update(SLOTS)
    outputs, records = [], []
    for case in cases():
        case = tuple(map(int, case))
        observed = reference(m, case)
        records.append(observed)
        outputs.append(' '.join(map(str, (*case, *observed)))+'\n')
    print(SHA, len(outputs), 'routes', m.steps, 'steps')
    for start in sorted(REAL | {PRE}):
        end = image.exact_fde(start)[1]
        print(hex(start), hex(end), sum(start <= pc < end for pc in m.seen), 'observed instructions')
    data = ''.join(outputs).encode()
    path = HERE / 'moves.tsv'
    if args.write:
        path.write_bytes(data)
    check(path.read_bytes() == data, 'fixture drift')
    print(hashlib.sha256(data).hexdigest(), path.name)
    controls(image, records)


if __name__ == '__main__':
    main()
