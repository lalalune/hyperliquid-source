#!/usr/bin/env python3
"""RE-010. Inspect #115 agent approvals on detached records."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import risk_position_update115 as cpu
from risk_position_update115 import RAX, RCX, RDX, RDI, RSI, R8, R9

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EX = cpu.HEAP_BASE
OUT, KEY, ACT, NAME, DEX, ROWS, TREE, STORE, BUFFER = (
    EX + i*0x1000 for i in range(5, 14))
MAX = 2**64-1
ABSENT = 1 << 63
USER, EFFECTIVE, AGENT = (bytes(range(i, i+20)) for i in (1, 31, 61))
NOW = (0xf6401a, 17, 123000000)
TOP, INNER, PARSE, APPLY = 0x2c05c70, 0x2cf0c40, 0x44b7020, 0x2c75620
SUCCESS = 0x1a2
SLOTS = {
    0x64e60b0: 0x43bbe90, 0x64e4ea8: 0x4524e40, 0x64e7fa0: PARSE, 0x64e96c0: 0x3d4f490, 0x64dfff0: 0x1628f50,
    0x64dfcb8: 0x167ff90, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30,
    0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0,
    0x64e7ed0: 0x3be8990, 0x64e7ed8: 0x3be79a0, 0x64e7ee0: 0x3be7200, 0x64e5be8: 0x46f3fc0,
}
IMPORTS = {0x64df568:'memmove', 0x64df508:'memcpy', 0x64df9f8:'bcmp', 0x64dfb50:'memcmp'}
REAL = {0x46f3fc0, 0x2443a40, 0x4716880, 0x29dfea0, 0x294bcd0, 0x2a8ae60, 0x4716be0, 0x4716cc0,
        INNER, PARSE, APPLY, 0x44e55a0, 0x44e5300, 0x44b6f90, 0x43cd5b0, 0x44e58d0,
        0x3d715e0, 0x3da8440, 0x3d96c70, 0x167ff90, 0x3d4f490, 0x1628f50,
        0x15ed960, 0x162a9a0, 0x16290d0}


def require(value, why):
    if not value:
        raise ValueError(why)


class Reached(Exception):
    pass


# 0x46f3fc0 lookup, after lazy initialization. The first address is
# materialized as three immediate stores, followed by three lane references.
CHAINS = {1: (0x64fdb50, 0x46e7ff0, 0x7db85a),
          2: (0x64fdb70, 0x46e87c0, 0x7db896),
          3: (0x64fdb30, 0x46e83c0, 0x7db81e)}


def addresses(m, mode):
    _, pc, base = CHAINS[mode]
    get = m.memory.bytes_at
    first = get(pc+0x53, 8) + get(pc+0x2a, 8) + get(pc+0x3b, 4)
    return [first] + [get(base+i*20, 20) for i in range(3)]


def owner(m, mode, special):
    if special <= -2:
        return m.memory.bytes_at(0x7c936d+20*(-special-2), 20)
    if special == -1:
        return addresses(m, mode % 3 + 1)[1]
    return addresses(m, mode)[special-1] if special else USER


WRITERS = {
    0x3be8990, 0x3be7200, 0x3be79a0, 0x4716b00, 0x4716d90, 0x4715c00,
    0x3ec5d20, 0x3eca380, 0x3eccdb0, 0x3ec6620, 0x3eca790, 0x3ee6c20, 0x3ee6fb0,
    0x4717440, 0x45927a0, 0x3900d60, 0x370cdc0, 0x43bbe90, 0x43bd550, 0x23703e0,
}


def initialize(m, user, primary=0, count=None, used=0, vaults=False, repeat=False):
    mem = m.memory
    put, get, read = mem.put_bytes, mem.bytes_at, mem.read
    m.real = m.real | WRITERS
    mem.statics[0x64f01d8] = 0
    put(EX+0x12000, bytes(0x1e000))
    main, names, reverse, pending = (EX+0x3af0+i*0x48 for i in (0, 1, 2, 4))
    rows = EX+0x28000

    def pack(p, fmt, *args):
        put(p, struct.pack('<'+fmt, *args))

    def table(p, number, entries, stride, key_offset, hash_offset, value_offset):
        base = EX+0x12000+number*0x5000
        ctrl = base+0x1000
        data = base+0x1800
        require(len(entries) < 224, 'capacity')
        pack(p, '9Q', 224, data, len(entries), ctrl, 255, 224-len(entries), len(entries), 0, 0)
        put(ctrl, bytes([255])*272)
        for i, (key, payload) in enumerate(entries):
            at = data+i*stride
            put(at+key_offset, key)
            put(at+value_offset, payload)
            h = m.run(0x4717440, {RDI: 0, RSI: 0, RDX: at+key_offset})
            pack(at+hash_offset, 'Q', h)
            ix = h & 255
            while read(ctrl+ix, 1) != 255:
                ix = (ix+1) & 255
            pack(ctrl+ix, 'B', h >> 57)
            if ix < 16:
                pack(ctrl+ix+256, 'B', h >> 57)
            pack(ctrl-8-ix*8, 'Q', i)

    previous = AGENT if primary == 2 else bytes([74])*20
    mapped = {}
    if primary:
        mapped[previous] = user
    table(main, 0, [(user, struct.pack('<iII', *NOW)+previous)] if primary else [], 64, 40, 32, 0)
    if count is not None:
        for i in range(count):
            addr = bytes([i+1])*20
            label = ('n0' if repeat and i == 2 else f'n{i}').encode()
            dest = rows+0x4000+i*16
            put(dest, label)
            pack(rows+i*56, '3QiII20s', len(label), dest, len(label), *NOW, addr)
            mapped[addr] = user
    table(names, 1, [] if count is None else [(user, struct.pack('<3Q', 212, rows, count))],
          56, 32, 24, 0)
    if used:
        mapped[AGENT] = user if used == 1 else EFFECTIVE
    table(reverse, 2, list(mapped.items()), 48, 8, 0, 28)
    table(pending, 3, [], 56, 32, 0, 8)
    if vaults:
        v = EX+0x2d000
        pack(EX+0xa18, '4Q', 4, v, 2, 3)
        for ix, owner, flag in ((2, user, 0), (3, user, 1), (0, EFFECTIVE, 0)):
            at = v+ix*0xd0
            put(at+0xb8, owner+bytes([flag]))
            pack(at+0x40, '2Q', v+0x800, 5)
        put(v+0x800, b'label')
        before = get(v, 4*0xd0)

    def entry(at):
        date = struct.unpack('<iII', get(at, 12))
        return [get(at+12, 20).hex(), date if date[0] else None]

    def capture():
        tag = read(OUT, 1)
        require(tag in (14, 15), ('outer tag', tag))
        code = read(OUT+16, 2) if tag == 15 else None
        if vaults:
            require(get(v, 4*0xd0) == before, 'vault mutation')
        for p in (main, names, reverse, pending):
            require(read(p+16, 8) == read(p+48, 8), 'index length')
        primary = extras = delayed = None
        if read(main+16, 8):
            pos = read(main+8, 8)
            require(get(pos+40, 20) == user, 'primary owner')
            primary = entry(pos)
        if read(names+16, 8):
            pos = read(names+8, 8)
            require(get(pos+32, 20) == user, 'extra owner')
            extras = []
            n = read(pos+16, 8)
            require(n <= 212, 'extra length')
            for i in range(n):
                at = read(pos+8, 8)+56*i
                label = get(read(at+8, 8), read(at+16, 8)).decode()
                extras.append([label]+entry(at+24))
        if read(pending+16, 8):
            pos = read(pending+8, 8)
            require(get(pos+32, 20) == user, 'pending owner')
            root = read(pos+8, 8)
            require(read(pos+24, 8) == read(root+0x16a, 2) == 1, 'singleton')
            delayed = [get(root, 20).hex(), struct.unpack('<iII', get(root+20, 12))]
        owners = []
        require(read(reverse+16, 8) <= 224, 'reverse length')
        for i in range(read(reverse+16, 8)):
            at = read(reverse+8, 8)+i*48
            owners.append([get(at+8, 20).hex(), get(at+28, 20).hex()])
        return dict(code=code, limit=read(OUT+24, 8) if code == 0x5a else None, primary=primary,
                    extras=extras, pending=delayed, owners=sorted(owners))
    return capture


def replay(m, name=None, zero=False, collision=0, pending=0, special=0, amount=0,
           now=NOW, alias=True, early=0, child=0, mode=3, write=None):
    mem = m.memory
    mem.reset(0x12000)
    put, read, get = mem.put_bytes, mem.read, mem.bytes_at
    put(EX, bytes(0x12000))
    mem.statics.update(SLOTS)
    mem.statics[0x64dfc30] = 0x479266
    for va in (0x64fdaf8, 0x64fd9a8, 0x64fda80+0x50, 0x64fda80+0x58,
               0x64fd958+0x40, 0x64fd958+0x48):
        mem.statics[va] = 0
    for slot in IMPORTS:
        mem.statics[slot] = slot
    m.real = REAL
    allocs = []
    trace = []
    agent = bytes(20) if zero else AGENT

    def pack(p, fmt, *args):
        put(p, struct.pack('<'+fmt, *args))

    def alloc(machine):
        size = machine.regs[RDI]
        require(0 < size <= 512 and len(allocs) < 16, ('allocation', size))
        dest = BUFFER+512*len(allocs)
        allocs.append(size)
        machine.regs[RAX] = dest

    def copy(machine):
        r = machine.regs
        mem.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def compare(machine):
        r = machine.regs
        a, b = (get(r[k], r[RDX]) for k in (RDI, RSI))
        r[RAX] = ((a > b) - (a < b)) & MAX

    def override(machine):
        put(machine.regs[RDI], bytes([alias])+EFFECTIVE)

    def check(machine):
        r = machine.regs
        require(get(r[RDX], 20) == (EFFECTIVE if alias else user), 'admission key')
        trace.append('check')
        pack(r[RDI], 'H', 0x99 if early == len(trace) else SUCCESS)

    def overflow(machine):
        trace.append('overflow')

    def stop(kind):
        def join(machine):
            r = machine.regs
            require(r[RSI] == EX+0x3af0 and get(r[RDX], 20) == user, 'update key')
            require(get(r[RCX], 12) == get(EX+0x60, 12), 'time copy')
            p = r[R8]
            label = None
            deadline = None
            if kind == 'remove':
                require(zero, 'removal')
                label = get(p, r[R9]).decode()
            else:
                if kind == 'extra':
                    label = get(read(p+8, 8), read(p+16, 8)).decode()
                    p += 24
                if read(p, 4):
                    deadline = struct.unpack('<iII', get(p, 12))
                require(get(p+12, 20) == agent, 'agent')
            raise Reached(dict(kind=kind, label=label, deadline=deadline,
                               limit=r[R9] if kind == 'extra' else None))
        return join

    def out_of_range(machine):
        trace.append('range')
        pack(machine.regs[RDI], 'QQ', 1, 123)

    noop = lambda _: None
    m.calls = {0x2a8ab70: override, 0x2c202b0: check, 0x2c206b0: check,
               0x1567a50: out_of_range}
    m.slots = {0x4524e40: overflow, 0x6355830: alloc, 0x635de30: noop, 0x64df508: copy, 0x64df9f8: compare,
               0x64dfb50: compare, 0x3be8990: stop('primary'),
               0x3be79a0: stop('remove'), 0x3be7200: stop('extra')}
    user = owner(m, mode, special)
    root = CHAINS[mode][0]
    mem.statics.update({root+24: 0, root: TREE, root+8: 0})
    pack(TREE+0xe6, 'H', 4)
    put(TREE+8, b''.join(addresses(m, mode)))
    put(KEY, user)
    pack(EX+0x60, 'iII', *now)
    put(ACT+0x40, agent)
    if name is None:
        pack(ACT, '3Q', ABSENT, MAX, MAX)
    else:
        data = name.encode()
        put(NAME, data)
        pack(ACT, '3Q', len(data), NAME, len(data))
    if collision in (1, -1):
        pack(EX+0x7c8, '2Q', DEX, 2)
        pack(DEX+0x510+0x68, '2Q', ROWS, 1)
        put(ROWS+0x80, agent if collision == 1 else EFFECTIVE)
    if collision in (2, -2):
        pack(EX+0x3f8, '2Q', ROWS, 1)
        put(ROWS+0x58, agent if collision == 2 else EFFECTIVE)
    pack(EX+0xb9a, 'B', mode)
    if amount:
        require(abs(collision) != 2, 'spot fixture occupied')
        pack(EX+0x3f8, '2Q', ROWS+0x100, 1)
        put(ROWS+0x158, user)
        pack(ROWS+0x140, '2Q', amount, 11)
    if child:
        require(abs(collision) != 1, 'DEX fixture occupied')
        pack(EX+0x3c60, '2Q', STORE+0x200, 1)
        put(STORE+0x220, user)
        pack(STORE+0x208, '2Q', STORE+0x300, 2)
        put(STORE+0x358, bytes(range(91, 111)))
        pack(EX+0x7c8, '2Q', DEX, 1)
        pack(DEX+0x68, '2Q', ROWS+0x200, 1)
        put(ROWS+0x280, bytes(range(91, 111)))
        pack(ROWS+0x250, '2Q', child, 23)
    if pending:
        pack(EX+0x3c18, '2Q', STORE, 1)
        put(STORE+0x20, user if pending == 1 else EFFECTIVE)
    if write is not None:
        m.slots[0x64df568] = copy
        capture = initialize(m, user, **write)
    try:
        m.run(TOP, {RDI: OUT, RSI: EX, RDX: KEY, RCX: ACT})
    except Reached as stop:
        return dict(stop.args[0], trace=trace)
    if write is not None:
        return capture()
    require(read(OUT, 1) == 15, 'reject')
    return dict(code=read(OUT+16, 2), trace=trace)
DIRECT = {
    0x3be89ff: 0x4716b00, 0x3be8a47: 0x4716d90, 0x3be8abc: 0x3eca380,
    0x3be8acf: 0x4715c00, 0x3be8b1e: 0x3eccdb0, 0x3be8b59: 0x3eca380,
    0x3be8ce8: 0x3900d60, 0x3be8d4d: 0x3eca790, 0x3be725e: 0x4716b00,
    0x3be72fc: 0x3ee6c20, 0x3be738c: 0x3ec6620, 0x3be77a1: 0x3eccdb0,
    0x3be7809: 0x3900d60, 0x3be7871: 0x3eca790, 0x3be7d58: 0x3900d60,
    0x3be7dc1: 0x3eca790, 0x3900ec5: 0x370cdc0, 0x2c76233: 0x23703e0,
    0x47174b4: 0x45927a0, 0x4715c7d: 0x3ec5d20, 0x4716b90: 0x3ee6fb0,
    0x2bdad15: TOP, 0x2c05c97: 0x2a8ab70, 0x2c05f06: 0x2c202b0, 0x2c05f3d: 0x2c206b0,
    0x2c05f77: INNER, 0x2c06006: 0x2443a40, 0x2cf0fae: APPLY,
    0x44b7048: 0x44e55a0, 0x44b708c: 0x43cd5b0, 0x44b7105: 0x3d715e0,
    0x44b74bf: 0x44b6f90, 0x3d4f569: 0x1567a50, 0x2c75edc: 0x4716880,
    0x2c75f2f: 0x29dfea0, 0x2c75f4f: 0x294bcd0, 0x29dfec1: 0x2a8ae60,
    0x294bd18: 0x2a8ae60, 0x2a8aebc: 0x4716be0, 0x2a8afc4: 0x4716cc0,
}



def audit(m):
    image = m.image

    def read(va, size):
        pos = image.offset(va)
        return image.blob[pos:pos+size]

    require(image.relative()[0x64dfc30] == 0x479266, 'whitespace table')
    require(read(0x7d2b95, 24) == b'valid_forevervalid_until', 'name tokens')
    for va, seconds in ((0x458e08, 6), (0x4592f0, 604800), (0x458ff0, 7776000)):
        require(read(va, 8) == struct.pack('<d', seconds), hex(va))
    for pc, addr in DIRECT.items():
        require(read(pc, 5) == b'\xe8' + struct.pack('<i', addr - pc - 5), hex(pc))
    for slot, addr in SLOTS.items():
        require(image.relative()[slot] == addr, hex(slot))
    dyn = {s: i for s, typ, add, i in image.relocations() if typ == 6 and add == 0}
    for slot, symbol in IMPORTS.items():
        name = struct.unpack('<I', read(image.named['.dynsym']['address'] + dyn[slot]*24, 4))[0]
        require(read(image.named['.dynstr']['address']+name, len(symbol)+1) ==
                symbol.encode()+b'\0', symbol)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    records = []
    decoded = {}
    sites = {}
    focus = set(DIRECT) | {
        0x3be8a31, 0x3be8a3b, 0x3be8a7e, 0x3be8add, 0x3be7218, 0x3be7222,
        0x3be7268, 0x3be741a, 0x3be760f, 0x3be764c, 0x3be767c, 0x3be76ac,
        0x3be76b3, 0x3be78c2, 0x3be78c8, 0x3be7b4c, 0x3be7d01, 0x3be7b8e,
        0x3be761e, 0x3be764e, 0x3be767e, 0x2c7630b, 0x237049c, 0x2c76277,
        0x2bdad05, 0x2c05f12, 0x2c05f49, 0x2cf0d40, 0x2cf0dfb, 0x44b7053,
        0x44b7229, 0x44b7095, 0x44b72ba, 0x44b748f, 0x2c75822, 0x2c758ae,
        0x2c759de, 0x2c75bd5, 0x2c75d89, 0x2c75e79, 0x2c75f54, 0x2c75feb,
        0x2c75ba8, 0x2c75e47, 0x2c76087, 0x2c75fd6, 0x2c75ff5, 0x294bcf6,
        0x2c75c6c, 0x2c75c73, 0x2a8aedc, 0x2a8afe1,
    }
    for start in sorted(REAL | WRITERS | {0x2bda7c0} | {init for _, init, _ in CHAINS.values()} | set(DIRECT.values()) | set(SLOTS.values())):
        end = image.exact_fde(start)[1]
        body = read(start, end-start)
        ops = list(decoder.disasm(body, start))
        require(sum(op.size for op in ops) == len(body), hex(start))
        pcs = [op.address for op in ops if op.address in m.seen]
        for op in ops:
            if op.address in focus:
                sites[hex(op.address)] = dict(raw=op.bytes.hex(), text=op.mnemonic+' '+op.op_str)
        if start in REAL | WRITERS | {TOP}:
            decoded.update({op.address: op for op in ops})
        records.append(dict(start=hex(start), end=hex(end), offset=image.offset(start),
                            size=len(body), sha256=hashlib.sha256(body).hexdigest(),
                            instructions=len(ops), visited=len(pcs)))
    require(m.seen <= decoded.keys(), {hex(image.fde(pc)[0]) for pc in m.seen - decoded.keys()})
    require(len(sites) == len(focus), 'instruction anchors')
    return dict(target_sha256=SHA, sites=sites, fdes=records, capstone=capstone.__version__,
                direct={hex(k): hex(v) for k, v in DIRECT.items()},
                imports={hex(k): v for k, v in IMPORTS.items()},
                bindings={hex(k): hex(v) for k, v in SLOTS.items()},
                instructions=m.steps, visited=len(m.seen)), decoded


def cases():
    for label in (None, '', ' ', 'a', '  a  ', '\0', 'x'*16, 'x'*17, 'q'*100, 'q'*101,
                  'é'*50, 'a'+'é'*50, 'valid_forever', 'valid_forever ', 'xvalid_forever',
                  'x valid_forever!', 'a valid_forever b valid_forever', 'VALID_FOREVER',
                  ' valid_forever valid_until 30000', 'xvalid_until 1 valid_forever',
                  'xvalid_until30000', ' valid_until +000023123', 'valid_until',
                  'a valid_until1valid_until2', '  x  valid_until  30000  ',
                  'valid_until'+'0'*84+'30000', 'x'*84+'valid_until30000',
                  'long name valid_until 1', 'valid_until -0', 'valid_until +',
                  'valid_until 30000.0', 'valid_until 3_0000', 'valid_until 3 0000'):
        for zero in (True, False):
            yield dict(name=label, zero=zero, alias=not zero)
    for ws in (' ', '\r\n', '\t', '\x0b', '\x0c', '\x85', '\xa0', '\u1680', '\u2000',
               '\u2007', '\u200b', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000', '\ufeff'):
        for token in ('valid_forever', 'valid_until'+ws+'30000'):
            yield dict(name=ws+'Ü'+ws+token+ws)
            yield dict(name=ws+token)
    for ms in (0, 1, 23122, 23123, 23124, 86400000, 15552017122, 15552017123, 15552017124,
               8210266876799999, 8210266876800000, 0x292f57ce8accbff, 0x292f57ce8accc00,
               MAX, MAX+1):
        for prefix in ('valid_until', 'A valid_until +'):
            yield dict(name=prefix+str(ms))
    for day, sec, ns in ((0xf6401a, 17, 122999999), (0xf6401a, 17, 123000001),
                         (0xf6401a, 86398, 999999999), (0x7fffd6de, 86399, 999999999),
                         (0x7fffd6de, 0, 0), (0xfa03c4, 86399, 1)):
        for label in (None, 'x', 'valid_until 23123', 'valid_until 15552017123',
                      'η valid_until 8210266876799999', 'y valid_forever'):
            yield dict(name=label, now=(day, sec, ns))
    for collision in (1, 2, 0, -1, -2):
        for pending in (0, 1, 2):
            for label in ('x', None, 'valid_until 0', 'valid_until -1'):
                for zero in (False, True):
                    yield dict(name=label, zero=zero, collision=collision, pending=pending)
    for mode in CHAINS:
        for special in (-1, 1, 2, 3, 4):
            yield dict(name='x', special=special, mode=mode, amount=MAX)
    for v in (0, 1, 9999999, 10000000, 10000001, 10**10-1, 10**10, 10**10+1,
              70*10**10-1, 70*10**10, 70*10**10+1, MAX):
        for special in (0, 1, 2):
            yield dict(name='abc', special=(0, 1, -1)[special], amount=v, mode=1+special)
        yield dict(name='x', amount=1, child=v)
        yield dict(name='x', child=v)
        yield dict(name='x', child=1, amount=v)


def write_cases():
    for primary in (0, 1, 2):
        for label in (None, 'valid_forever', 'valid_until 23123'):
            for zero in (True, False):
                yield dict(name=label, zero=zero, write=dict(primary=primary, vaults=True))
    for used in (1, 2):
        for label in (None, 'n0', 'x', 'x'*17):
            for primary in (0, 1):
                yield dict(name=label, write=dict(primary=primary, used=used))
    for count in (None, 0, 1, 2, 3, 4):
        for zero in (False, True):
            for name in ('n0', 'n1 valid_forever', 'n2 valid_until 23123', 'n3', 'ë'*8,
                         'ë'*8+'!', 'a', '  n1  ', 'n4 valid_until 0'):
                yield dict(name=name, zero=zero, write=dict(count=count, vaults=True))
    for special in (-4, -3, -2, -1, 0, 1, 2, 3, 4):
        yield dict(name='x', special=special, write=dict(count=24))
    for amount, cap in ((0, 3), (10**7, 23), (10**10, 25), (MAX, 163)):
        for count in (cap-1, cap):
            yield dict(name='x', amount=amount, write=dict(count=count))
    for now in ((0xf6401a, 86395, 999999999), (0x7fffd6de, 86396, 0)):
        for zero in (True, False):
            yield dict(name='n0 valid_forever', zero=zero, now=now, write=dict(count=4, repeat=True))
            yield dict(name='valid_forever', zero=zero, now=now, write=dict(primary=1))


def trial(m, inputs):
    import inspect
    params = inspect.signature(replay).parameters
    defaults = {k: v.default for k, v in params.items() if k != 'm'}
    rows = []
    for args in inputs:
        out = replay(m, **args)
        rows.append(json.dumps(dict(**(defaults | args), expected=out,
                                    user=owner(m, args.get('mode', 3), args.get('special', 0)).hex()), separators=(',', ':'), sort_keys=True))
    return '\n'.join(rows)+'\n'


def controls(image, decoder):
    result = []
    for site, offset, bit, args in (
            (0x3be8a31, -2, 1, dict(write=dict(used=2))),
            (0x3be8a3b, 1, 1, dict(write=dict(primary=2))),
            (0x3be8a7e, 1, 1, dict(write=dict(primary=2))),
            (0x3be8add, 1, 1, dict(write=dict(primary=1), zero=True)),
            (0x3be7222, -2, 1, dict(name='x'*17, write={})),
            (0x3be7268, -2, 1, dict(name='x', write=dict(used=1))),
            (0x3be741a, 0, 1, dict(name='n1', write=dict(count=3))),
            (0x3be760f, -1, 1, dict(name='x', write=dict(count=3))),
            (0x3be764c, 0, 1, dict(name='x', special=-2, write=dict(count=3))),
            (0x3be767c, 0, 1, dict(name='x', special=-3, write=dict(count=3))),
            (0x3be76ac, 0, 1, dict(name='x', special=-4, write=dict(count=3))),
            (0x3be76b3, 1, 1, dict(name='x', write=dict(count=3))),
            (0x3be78c2, -2, 1, dict(name='x', write=dict(count=3))),
            (0x3be7b4c, 0, 1, dict(name='n1', zero=True, write=dict(count=3))),
            (0x3be7d01, -2, 1, dict(name='x', zero=True, write={})),
            (0x2c7630b, -2, 1, dict(write={})),
            (0x2c05f12, 1, 1, dict(early=1)),
            (0x2c05f49, 1, 1, dict(early=2)),
            (0x2cf0d40, -1, 1, dict(name='x'*101)),
            (0x44b7053, 2, 1, dict(name='valid_forever')),
            (0x44b7229, -1, 1, dict(name='valid_until +30000')),
            (0x44b7095, -2, 1, dict(name='xvalid_forever')),
            (0x44b72ba, -2, 1, dict(name='valid_until -1')),
            (0x2c75822, -2, 1, dict(collision=1)),
            (0x2c758ae, -4, 1, dict(name='valid_until 23123')),
            (0x2c759de, -4, 1, dict(name='valid_until 15552017124')),
            (0x2c75bd5, -2, 1, dict(name='valid_until 1')),
            (0x2c75d89, -2, 1, dict(pending=1)),
            (0x2c75e79, -4, 1, dict(name='a', special=1)),
            (0x2c75f54, -4, 1, dict(name='a', amount=10000000)),
            (0x2c75feb, -4, 1, dict(name='a', amount=MAX)),
            (0x2c75ff5, -1, 1, dict(name='a', amount=10**10)),
            (0x294bcf6, -1, 1, dict(name='a', child=10**10)),
            (0x2a8afe1, -1, 8, dict(name='a', amount=10**10)),
            (0x2a8aedc, -1, 8, dict(name='a', child=10**10))):
        op = decoder[site]
        at = site + offset % op.size
        old = op.bytes[offset]
        normal = replay(cpu.Machine(image), **args)
        corrupt = cpu.Machine(image, patches={at: old ^ bit})
        try:
            other = replay(corrupt, **args)
        except (ValueError, cpu.Halt) as error:
            effect = str(error)
        else:
            require(other != normal, ('undetected', hex(site)))
            effect = other
        require(site in corrupt.seen, ('unvisited', hex(site)))
        result.append(dict(instruction=hex(site), address=hex(at), args=args, before=old,
                           after=old ^ bit, normal=normal, effect=effect))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    machine = cpu.Machine(cpu.load_image(expected=SHA))
    matrix = trial(machine, cases())
    writes = trial(machine, write_cases())
    record, decoded = audit(machine)
    record['corruptions'] = controls(machine.image, decoded)
    for name, data in [('cases.jsonl', matrix), ('writes.jsonl', writes), ('records.json', json.dumps(record, indent=2, sort_keys=True)+'\n')]:
        path = HERE / name
        if args.write:
            path.write_text(data)
        require(path.read_text() == data, name)
    print('RE-010 node #115', SHA)
    print(len(record['fdes']), 'exact FDEs,', len(SLOTS), 'linked slots,', len(IMPORTS), 'imports')
    print(len(matrix.splitlines()), 'call inputs,', len(writes.splitlines()), 'writer cases,', machine.steps, 'steps,',
          len(machine.seen), 'visited instructions,', len(record['corruptions']), 'rejected corruptions')
