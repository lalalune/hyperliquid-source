#!/usr/bin/env python3
"""Compare DEX legs against interpreted #115 instructions on detached memory."""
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
from risk_position_update115 import RDI, RSI, RDX, RCX, R8, R9, RAX

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LEG = 0x2a82ea0
REAL = {0x2a83960, 0x24cd450, 0x446bdd0, 0x421a520, 0x3bf4fa0,
        0x45584b0, 0x45547e0, 0x3c49360, 0x3bf4b00, 0x3bfa910, 0x434f660,
        0x4472ea0, 0x447db40}
SLOTS = {0x64e5078: 0x446bdd0, 0x64e64a0: 0x3bf4fa0, 0x64e5af8: 0x3bf4b00,
         0x64e7170: 0x447db40, 0x64e7168: 0x3c49360, 0x64e6d20: 0x3beb980,
         0x64e5ae8: 0x421a520, 0x64e4ea8: 0x4524e40, 0x64e00c0: 0x1681de0}
EX, DEX, USER, OUT, ROW, COUNTS, SPOT, COINS, META, PRICES, RESERVE, BUCKET = (
    cpu.HEAP_BASE + 0x1000 * i for i in range(12)
)
MAX = (1 << 64)-1
MIN, HI = -(1 << 63), (1 << 63)-1
KEY = bytes([1])*20
EXEMPT = bytes.fromhex('010461c14e146ac35fe42271bdc1134ee31c703a')


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def cases():
    rng = random.Random(LEG)
    choose = rng.choice
    for i in range(1536):
        to_spot, dex, token = (i & 1), ((i >> 1) & 1), ((i >> 2) % 3)
        amount = choose([0, 1, 2, 99, 100, 101, 9999, 10000, 1234567, MAX//100,
                         MAX//100+1, HI]) if i % 7 else 1
        available = min(amount, MAX//100) * 100
        base = choose([MIN, -1, 0, 1, 99, 100, 9999, 10000, amount, HI])
        if to_spot and i % 5 != 0:
            base = min(HI, amount+choose([0, 1, 777, 1500]))
        hold = choose([0, 1, 300, 12345, MAX-1]) if i % 3 else 0
        total = choose([0, available, min(MAX, hold+available),
                        max(0, available-1), min(MAX, hold+available+1), MAX])
        price = choose([0., -1., 1., 0.005, 1.99, 99.99999999999999, 100., 10000.,
                        float('inf'), float('nan'), 1e30])
        if i % 43 == 1:
            price = -1e30
        entry = choose([0, 0, 0, 100, 10000, MAX//100-1, MAX//100, MAX])
        entry_price = choose([-1, 0, 1, 2, 23, 1000000, MAX])
        meta_count = 0 if token == 0 and i % 17 == 0 else 3
        yield (to_spot, dex, token, amount, base, choose([0, 1, 100, HI]), int(i % 9 == 0),
               choose([MIN, -1, 0, 1, HI]), total, hold, entry, entry_price, meta_count,
               struct.unpack('<Q', struct.pack('<d', price))[0], choose([MIN, -1, 0, 1, HI]))


class InvalidProduct(Exception):
    pass


def reference(m, case):
    (to_spot, dex, token, amount, base, reserve, exempt, aggregate, total, hold,
     entry, entry_price, count, price, secondary) = case
    key = EXEMPT if exempt else KEY
    mem = m.memory
    mem.reset(0x10000)
    mem.put_bytes(EX, bytes(0xc000))
    row = DEX + dex*0x510
    read = mem.read
    events = []

    def pack(addr, fmt, *values):
        mem.put_bytes(addr, struct.pack('<'+fmt, *values))

    def signed(addr):
        return struct.unpack('<q', mem.bytes_at(addr, 8))[0]

    def user(addr):
        check(mem.bytes_at(addr, 20) == key, 'address')

    def ret(v):
        return lambda machine: machine.regs.__setitem__(RAX, v)

    def lookup(addr, result):
        def probe(machine):
            r = machine.regs
            check(r[RDI] == addr, 'account lookup')
            user(r[RSI])
            r[RAX] = result
        return probe

    def margin(machine):
        r = machine.regs
        check(r[RSI] == ROW and r[RCX] == 4 and r[R9] == row+0x148, 'margin arguments')
        pack(r[RDI], 'qq', signed(ROW+0x48), 0)

    def insert(machine):
        r = machine.regs
        check(read(r[RSI], 8) == row+0x128, 'DEX membership')
        user(r[RSI]+0x20)
        events.append('touch')

    def credit(machine):
        r = machine.regs
        check((r[RDI], r[RDX]) == (EX+0x610, token), 'credit token')
        user(r[RSI])
        events.append('credit')

    def token_entry(machine):
        r = machine.regs
        check(r[RSI] == SPOT and r[RDX] == token, 'balance key')

    def record(machine):
        check(read(machine.regs[RDI]+8, 8) == EX+0x968, 'counter map')
        events.append('update')
        machine.regs[RAX] = COUNTS

    def drop(machine):
        pass

    # Only the no-position summary, container operations and reporting
    # are hooks. All balance writes and scaling are interpreted.
    m.calls = {
        0x44e0810: drop, 0x2aae850: drop, 0x3d08df0: drop,
        0x4716be0: lookup(row+0x60, ROW), 0x47171f0: lookup(row+0xa8, RESERVE),
        0x4716cc0: lookup(EX+0x3f0, SPOT), 0x4717440: ret(0),
        0x3ee6740: ret(BUCKET), 0x4717ed0: ret(ROW), 0x3708fc0: insert,
        0x3ee69c0: ret(BUCKET), 0x4717fb0: ret(SPOT), 0x3ccabb0: token_entry,
        0x3f16820: ret(COINS+8), 0x3c003c0: credit,
        0x2b6e540: ret(0), 0x26fe6d0: ret(BUCKET), 0x26f6bd0: record,
    }
    def bad_abs(machine):
        check(machine.regs[RDI] == 0x6493650, 'abs fault location')
        raise InvalidProduct

    m.slots = {0x3beb980: margin, 0x4524e40: drop, 0x1681de0: bad_abs}
    mem.statics.update({0x64fdaf8: 0, 0x64fd9a8: 0})
    mem.put_bytes(USER, key)
    pack(EX+0x7c8, 'QQ', DEX, 2)
    pack(row+0x50, 'QQ', dex, token)
    pack(row+0x4a8, 'q', aggregate)
    pack(row+0x4e0, 'Q', price)
    pack(ROW+0x48, 'q', base)
    pack(RESERVE+0x48, 'Q', reserve)
    pack(COUNTS+0x18, 'q', secondary)
    pack(EX+0x3f0, 'QQQ', 1, SPOT, 1)
    pack(SPOT, 'QQQQ', 1, COINS, 0, 1)
    pack(COINS, 'QQQQ', token, total, hold, entry)
    pack(EX+0xb0, 'QQ', META, count)
    for i in range(3):
        pack(META+i*0x158+0x48, 'BB', i, 6-i)
    pack(EX+0x318, 'QQQQ', 1, PRICES, 0, int(entry_price >= 0))
    pack(PRICES, 'QQ', token, max(0, entry_price))
    try:
        m.run(LEG, {RDI: OUT, RSI: EX, RDX: dex, RCX: USER, R8: to_spot, R9: amount})
        status = read(OUT, 2)
    except InvalidProduct:
        status = 'abs'
    return (status, signed(ROW+0x48), signed(row+0x4a8), read(COINS+8, 8),
            read(COINS+16, 8), read(COINS+24, 8), signed(COUNTS+0x18),
            ','.join(events) if events else '-')


def controls(image, observed):
    # Require an observable change in the returned tag, a data word,
    # or a recorded map effect. An interpreter halt is a test failure.
    for address, old, new in [
        (0x2a8312e, 100, 99),     # spot scale
        (0x2a8314f, 6, 5),        # overflow status
        (0x2a83187, 0x34, 0x33), # low DEX status
        (0x2a83208, 0x59, 0x58), # price operation
        (0x2a832b0, 0x47, 0x27), # finite bound
        (0x2a834c1, 1, 0),        # spot side
        (0x2a8350b, 1, 0x29),    # DEX aggregate (deposit)
        (0x2a836a7, 0x29, 1),    # DEX aggregate (withdrawal)
        (0x2a8373a, 11, 10),     # user counter scale
        (0x2a83743, 1, 0x29),
        (0x2a83a71, 1, 0x29),
        (0x3bf50bd, 0x96, 0x92), # sufficient -> strictly greater
        (0x3bf4b15, 0x83, 0x87), # metadata extent
        (0x3bf4be4, 8, 16),      # hold destination
        (0x3bfaa15, 0x29, 1),    # hold debit
        (0x3bfab23, 0x59, 0x58), # proportional entry value
        (0x3c49389, 0x48, 0x49), # metadata fallback
        (0x44730c0, 1, 0x29),    # account credit
        (0x447dd60, 0x29, 1),    # account debit
        (0x446bf1e, 0x29, 1),    # reserve
        (0x446be66, 0x85, 0x84), # exempt user
        (0x434f68c, 0x48, 0x49), # size decimal
    ]:
        check(image.blob[image.offset(address)] == old, hex(address))
        machine = cpu.Machine(image, {address: new})
        machine.real = REAL
        machine.memory.statics.update(SLOTS)
        for i, case in enumerate(cases()):
            if reference(machine, case) != observed[i]:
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
    m = cpu.Machine(image)
    m.real = REAL
    m.memory.statics.update(SLOTS)
    outputs, records = [], []
    for case in cases():
        observed = reference(m, case)
        records.append(observed)
        outputs.append(' '.join(map(str, (*case, *observed)))+'\n')
    print(SHA, len(outputs), 'legs', m.steps, 'steps')
    for start in sorted(REAL | {LEG}):
        end = image.exact_fde(start)[1]
        print(hex(start), hex(end), sum(start <= pc < end for pc in m.seen), 'observed instructions')
    data = ''.join(outputs).encode()
    path = HERE / 'legs.tsv'
    if args.write:
        path.write_bytes(data)
    check(path.read_bytes() == data, 'fixture drift')
    print(hashlib.sha256(data).hexdigest(), path.name)
    controls(image, records)


if __name__ == '__main__':
    main()

