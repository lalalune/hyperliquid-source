#!/usr/bin/env python3
"""RE-010. Offline instruction paths for node #115 USD class transfers."""
import argparse
import hashlib
import importlib.util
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
OUT, KEY, ACT, TEXT, ROW, USER_ROW, TREE, ROOT_DEX, BUFFER = (
    EX + i*0x1000 for i in range(5, 14))
USER, ACCOUNT, ALIAS = (bytes([i])*20 for i in (0x11, 0xab, 0x22))
LIMIT = 0xccccccccccccccc
OK = 0x1a2
TOP = {51: 0x2c1b7d0, 59: 0x2c139b0}
SLOTS = {
    0x64e50c0: 0x44c83f0, 0x64dfcb8: 0x167ff90, 0x64e0b88: 0x150d640,
    0x64e0b90: 0x5c4dab0, 0x64e4e60: 0x43099f0, 0x64e6468: 0x421e9d0,
    0x64e95c0: 0x5c44210, 0x64e0048: 0x16876b0, 0x64ea6a0: 0x5c457a0,
    0x64ea6b0: 0x5c442f0, 0x64ea6a8: 0x5c448a0, 0x64e6ad0: 0x3fbb2a0,
    0x64df6e8: 0x141e3a0,
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df6a0: 0x1680c30,
}
DATA = {0x64e71a8: 0x64fd9b0, 0x64dfc30: 0x479266}
IMPORTS = {0x64df508: 'memcpy', 0x64df9f8: 'bcmp', 0x64dfb50: 'memcmp'}
REAL = {
    0x23989e0, 0x239d920, 0x2c037a0, 0x44c83f0, 0x2c00d20, 0x2a8a770,
    0x167ff90, 0x3d715e0, 0x3da8440, 0x3d96c70, 0x44e55a0,
    0x150d640, 0x5c4dab0, 0x5c4d920, 0x43099f0, 0x421e9d0, 0x3fbb2a0,
    0x5c44210, 0x5c42950, 0x5c42b60, 0x5c422e0, 0x5c42380, 0x5c43a20,
    0x5c424a0, 0x5c42540, 0x5c45b60, 0x5c42c40, 0x5c43970, 0x5c424f0, 0x5c43ae0, 0x5c42330, 0x5c43b20, 0x5c42ce0,
    0x5c42710, 0x5c422c0, 0x5c439f0, 0x5c42870,
    0x5c43b40, 0x5c45180, 0x5c457a0, 0x5c442f0, 0x5c448a0, 0x5c46bb0,
    0x5c456c0, 0x5c45560, 0x5c46390, 0x5c465c0,
}


def require(value, why):
    if not value:
        raise ValueError(why)


def replay(m, arm=51, value='1', direction=1, owner=0, kind=0, flags=0, reject=0, book=None):
    mem = m.memory
    mem.reset(0x12000)
    put, read, get = mem.put_bytes, mem.read, mem.bytes_at
    put(EX, bytes(0x12000))
    mem.statics.update(SLOTS)
    mem.statics.update(DATA)
    mem.statics[0x64fd9f0] = 0
    for slot in IMPORTS:
        mem.statics[slot] = slot
    m.real = REAL
    allocated = []
    freed = []
    trace = []

    def pack(at, fmt, *values):
        put(at, struct.pack('<'+fmt, *values))

    def alloc(machine):
        size = machine.regs[RDI]
        require(0 < size <= 512 and len(allocated) < 12, ('alloc', size))
        start = BUFFER + 512*len(allocated)
        allocated.append((start, size))
        machine.regs[RAX] = start

    def release(machine):
        r = machine.regs
        freed.append((r[RDI], r[RSI]))

    def copy(machine):
        r = machine.regs
        mem.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def compare(machine):
        r = machine.regs
        a, b = (get(r[k], r[RDX]) for k in (RDI, RSI))
        r[RAX] = ((a > b) - (a < b)) & (2**64-1)

    def select(machine):
        r = machine.regs
        require(get(r[RSI], 16) == struct.pack('<QQ', 2, 0), 'DEX key')
        trace.append('select')

    def check(machine):
        r = machine.regs
        require(get(r[RDX], 20) == ALIAS and r[RSI] == EX, 'admission key')
        trace.append('admit')
        pack(r[RDI], 'H', OK)

    def leg(machine):
        r = machine.regs
        require(r[RSI] == EX and r[RDX] == 0, 'DEX argument')
        trace.append((get(r[RCX], 20).hex(), r[R8], r[R9]))
        status = reject or OK
        if book:
            status = book(get(r[RCX], 20), r[R8], r[R9])
        pack(r[RDI], 'H', status)

    def invalid_float(machine):
        r = machine.regs
        require(get(r[RSI], r[RDX]) in (b'', b'bad', b' 1', b'1 '), 'invalid decimal')
        pack(r[RDI], 'B', 1)

    def address_error(machine):
        pack(TREE, 'QQ', TREE+8, 0x14cbdd0)
        machine.regs[RAX] = TREE

    m.calls = {0x14cbdd0: address_error, 0x14ccab0: address_error,0x2a8ab70: lambda x: put(x.regs[RDI], b'\1'+ALIAS),
               0x243d590: select, 0x2c202b0: check, 0x2c206b0: check, 0x2a82ea0: leg}
    m.slots = {0x141e3a0: lambda _: None, 0x14cbdd0: lambda _: None,0x6355830: alloc, 0x635de30: release, 0x64df508: copy,
               0x64df9f8: compare, 0x64dfb50: compare, 0x16876b0: invalid_float}
    put(KEY, USER)
    if arm == 51:
        raw = value.encode()
        put(TEXT, raw)
        pack(ACT, '3Q', len(raw), TEXT, len(raw))
        pack(ACT+0x40, 'B', direction)
    else:
        pack(ACT, 'QB', value, direction)
    if owner:
        pack(EX+0x3ca8, 'QQ', ROW, 1)
        put(ROW+8, ACCOUNT)
        put(ROW+28, USER if owner == 1 else ALIAS)
    pack(EX+0x970, 'QQ', USER_ROW, 1)
    put(USER_ROW+0x48, ACCOUNT if arm == 51 and 'subaccount:' in value and owner == 1 else USER)
    pack(USER_ROW+0x44, 'B', kind)
    pack(EX+0x7b8, 'BB', flags & 1, (flags >> 1) & 1)
    pack(EX+0x42ac, 'B', flags >> 2)
    m.run(TOP[arm], {RDI: OUT, RSI: EX, RDX: KEY, RCX: ACT})
    require(trace[:3] == ['select', 'admit', 'admit'] and len(trace) in (3, 4), trace)
    require(get(KEY, 20) == USER and sorted(allocated) == sorted(freed), (allocated, freed))
    tag = read(OUT, 1)
    require(tag in (14, 15), ('reply', tag))
    code = read(OUT+16, 2) if tag == 15 else OK
    if code == 0xeb:
        require(get(OUT+18, 20) == USER, 'owner reject')
        return (code, get(OUT+38, 20).hex(), 0, 0)
    if code == 0x154:
        return (code, '-', 0, read(OUT+24, 8))
    if code == 0x158:
        require(read(OUT+24, 8) == ACT, 'long header')
    if len(trace) == 4:
        require(book or code == (reject or OK), ('leg result', code))
        return (code, *trace[-1])
    require(code != OK, 'missing leg')
    return (code, '-', 0, 0)


def cases():
    suffix = 'subaccount:0x' + 'Ab'*20
    for kind in (0, 2, 3, 4, 5, 255):
        for flags in range(8):
            for direction in (0, 1):
                for arm, value, owner in ((51, '12.0000005', 0), (51, '0.0000015 '+suffix, 1),
                                          (59, 12345, 0), (59, LIMIT, 0)):
                    yield dict(arm=arm, value=value, direction=direction, owner=owner,
                               kind=kind, flags=flags)
    for direction in (0, 1):
        for amount in (0, 1, LIMIT-1, LIMIT+1, 2**64-1):
            yield dict(arm=59, value=amount, direction=direction, owner=0, kind=0, flags=0)
        for text in ('', '0', '.000001', '-1', '-0.0000005', '0.0000025', 'bad', ' 1', '1 ',
                     '9223372036854.775806', '9223372036854.775807', '9223372036854.775808',
                     '0'*100, '1'*101, '0'*(100-len(suffix))+suffix, '0'*(101-len(suffix))+suffix,
                     '1\t'+suffix, '2\u2003'+suffix, '3'+suffix, '4 '+suffix, 'bad'+suffix,
                     suffix, '5subaccount:', 'badsubaccount:x', '1subaccount:'+USER.hex(),
                     '1subaccount:'+ACCOUNT.hex(), '1subaccount:0X'+ACCOUNT.hex(),
                     '1subaccount:0x00'+ACCOUNT.hex(), '1subaccount:00'+ACCOUNT.hex(),
                     '1'+suffix+'x', '1subaccount:'+suffix, '1subaccount:'+'zz'*20):
            for owner in (0, 1, 2):
                yield dict(arm=51, value=text, direction=direction, owner=owner, kind=0, flags=0)

class Reach(Exception):
    pass


class Vault(cpu.Machine):
    def step(self, row):
        if row.va == 0x2a83119:
            raise Reach('admitted')
        return super().step(row)


def vault(m, found, enabled, token, missing=False):
    mem = m.memory
    mem.reset(0x12000)
    put = mem.put_bytes
    put(EX, bytes(0x12000))
    mem.statics.update(SLOTS)
    mem.statics[0x64dfb50] = 0x64dfb50
    put(KEY, USER)
    put(EX+0x7c8, struct.pack('<QQ', ROOT_DEX, int(not missing)))
    put(ROOT_DEX+0x58, struct.pack('<Q', token))
    put(EX+0xa18, struct.pack('<QQQ', 1 << 63, TREE, 0))
    put(TREE+0x7f0, USER if found else ALIAS)
    put(TREE+0x8ce, struct.pack('<H', 1))
    put(TREE+8+0xb7, bytes([enabled]))

    def compare(machine):
        r = machine.regs
        a, b = (mem.bytes_at(r[k], r[RDX]) for k in (RDI, RSI))
        machine.regs[RAX] = ((a > b) - (a < b)) & (2**64-1)

    def unwrap(machine):
        require(mem.read(machine.regs[RDX], 2) == 0x156, 'unwrap data')
        raise Reach('unwrap')

    m.calls = {0x44e0810: lambda _: None}
    m.slots = {0x64dfb50: compare, 0x1680c30: unwrap}
    try:
        m.run(0x2a82ea0, {RDI: OUT, RSI: EX, RDX: 0, RCX: KEY, R8: 0, R9: 0})
    except Reach as stop:
        return stop.args[0]
    return mem.read(OUT, 2)


def rows(m):
    output = []
    for case in cases():
        value = case['value']
        arg = (value.encode().hex() or '-') if case['arm'] == 51 else str(value)
        inputs = [case['arm'], arg, case['direction'], case['owner'], case['kind'], case['flags']]
        output.append(' '.join(map(str, [*inputs, *replay(m, **case)])))
    return '\n'.join(output)+'\n'

# Pass the actual machine arguments to the ledger interpreter and return
# its actual status to the parent. Its exchange lives in a separate heap.
def balances(m):
    file = HERE.parent/'RE-010-node115-account-ledgers'/'legs.py'
    spec = importlib.util.spec_from_file_location('legs', file)
    legs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(legs)
    require(legs.SHA == SHA and legs.LEG == 0x2a82ea0, 'leg binding')
    child = cpu.Machine(m.image)
    require(all(m.image.relative()[s] == a for s, a in legs.SLOTS.items()), 'ledger slots')
    child.memory.statics.update(legs.SLOTS)
    child.real = legs.REAL
    price, = struct.unpack('<Q', struct.pack('<d', 10000.0))
    output = []
    for path in (0, 1, 2):
        for direction in (0, 1):
            for balance in (0, 10, 17, 1000):
                for n in (0, 1, 3, 7, 10, 19, 184467440737095517):
                    text = f'{n//1000000}.{n%1000000:06d}'
                    if path == 1:
                        text += ' subaccount:' + ACCOUNT.hex()
                    observed = []

                    def book(key, mode, amount):
                        legs.KEY = key
                        observed.append(legs.reference(child, (mode, 0, 0, amount, balance, 2, 0, 8,
                                                               1800, 100, 800, -1, 1, price, 5)))
                        return observed[-1][0]

                    code, key, mode, amount = replay(m, arm=59 if path == 2 else 51, direction=direction,
                                                      value=n if path == 2 else text, owner=1, book=book)
                    require(len(observed) == 1 and observed[0][0] == code, 'ledger return')
                    require(key == (ACCOUNT if path == 1 else USER).hex(), 'ledger account')
                    require((mode, amount) == (1-direction, n), 'ledger input')
                    output.append(' '.join(map(str, [path, direction, balance, n, *observed[0]])))
    return '\n'.join(output)+'\n', child, legs

DIRECT = {
    0x2bdb109: TOP[51], 0x2bdafaa: TOP[59],
    0x2c1b7f7: 0x2a8ab70, 0x2c139d7: 0x2a8ab70,
    0x2c1ba68: 0x243d590, 0x2c13c48: 0x243d590,
    0x2c1ba9e: 0x2c202b0, 0x2c13c7e: 0x2c202b0,
    0x2c1bad3: 0x2c206b0, 0x2c13cb5: 0x2c206b0,
    0x2c1bb0d: 0x23989e0, 0x2c13cd8: 0x239d920,
    0x2398a6d: 0x2c00d20, 0x2398abc: 0x2a8a770, 0x239d95f: 0x2a8a770,
    0x2398b94: 0x2c037a0, 0x239d9bd: 0x2c037a0, 0x2c037e7: 0x2a82ea0,
    0x44c845e: 0x3d715e0, 0x44c8486: 0x44e55a0, 0x2c03862: 0x421dc00,
    0x2a82f05: 0x44e0810,
}


def audit(m, v, child, legs):
    image = m.image

    def read(va, size):
        p = image.offset(va)
        return image.blob[p:p+size]

    for index, entry in [(51, 0x2bdb0f9), (59, 0x2bdaf9a)]:
        require(read(0x609f00+4*index, 4) == struct.pack('<i', entry-0x609f00), index)
        require(read(entry, 4) == bytes.fromhex('4983c708'), 'payload offset')
    require(read(0x7d2e90, 11) == b'subaccount:', 'split delimiter')
    require(read(0x4599a0, 8) == struct.pack('<d', 1e6), 'event scale')
    require(read(0x7bf998+13*4, 4) == struct.pack('<i', 0x3fbb3a4-0x7bf998), 'event arm')
    require(read(0x7d3212, 43) == b'called `Result::unwrap()` on an `Err` value', 'missing DEX')
    for pc, addr in DIRECT.items():
        require(read(pc, 5) == b'\xe8' + struct.pack('<i', addr-pc-5), hex(pc))
    relative = image.relative()
    for pc, addr in (SLOTS | DATA).items():
        require(relative[pc] == addr, hex(pc))
    dyn = {s: i for s, typ, add, i in image.relocations() if typ == 6 and add == 0}
    for slot, symbol in IMPORTS.items():
        name = struct.unpack('<I', read(image.named['.dynsym']['address'] + dyn[slot]*24, 4))[0]
        require(read(image.named['.dynstr']['address']+name, len(symbol)+1) ==
                symbol.encode()+b'\0', symbol)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    records = []
    decoded = {}
    seen = m.seen | v.seen | child.seen
    for start in sorted(REAL | legs.REAL | {0x2bda7c0, 0x14cbdd0, 0x14ccab0} | set(DIRECT.values()) | set(SLOTS.values())):
        end = image.exact_fde(start)[1]
        body = read(start, end-start)
        ops = list(decoder.disasm(body, start))
        require(sum(op.size for op in ops) == len(body), hex(start))
        decoded.update((op.address, op) for op in ops)
        records.append(dict(start=hex(start), end=hex(end), sha256=hashlib.sha256(body).hexdigest(),
                            instructions=len(ops), visited=sum(op.address in seen for op in ops)))
    require(seen <= decoded.keys(), sorted(set(hex(image.fde(pc)[0]) for pc in seen-decoded.keys())))
    return records, decoded


def controls(image, decoded):
    address = 'subaccount:' + ACCOUNT.hex()
    sys = dict(arm=59, value=LIMIT)
    result = []
    for site, offset, args in [
            (0x23989fa, -1, dict(value='0'*100)),
            (0x44c84ca, -2, dict(value='')),
            (0x44c841a, 2, dict(value='1'+address, owner=1)),
            (0x44c8549, 1, dict(value='1.5')),
            (0x44c8544, 1, dict(value='0.0000005')),
            (0x2c00e46, -2, dict(value='1'+address, owner=2)),
            (0x2398ac5, -1, dict(kind=4, flags=1)),
            (0x2398b6f, -1, dict(kind=2)),
            (0x239d933, 2, sys),
            (0x239d97e, -2, sys),
            (0x239d968, -1, dict(arm=59, value=2, kind=4, flags=2)),
            (0x239d99d, -1, dict(arm=59, value=2, kind=2)),
            (0x2c037bb, -2, dict(flags=4)),
            (0x2c037d4, -1, dict(value='2.5')),
            (0x2c0392d, -2, dict(value='2.5')),
            (0x2a830a3, -2, dict(found=1, enabled=0, token=0)),
            (0x2a830b5, -1, dict(found=1, enabled=1, token=0))]:
        op = decoded[site]
        at = site + offset % op.size
        old = op.bytes[offset]
        run = vault if 'found' in args else replay
        machine = Vault if run == vault else cpu.Machine
        normal = run(machine(image), **args)
        bit = 2 if site == 0x44c8544 else 1
        mutant = machine(image, patches={at: old ^ bit})
        try:
            effect = run(mutant, **args)
        except (ValueError, cpu.Halt) as error:
            effect = str(error)
        require(site in mutant.seen and effect != normal, ('undetected', hex(site), effect))
        result.append(dict(pc=hex(site), address=hex(at), raw=op.bytes.hex(),
                           original=old, changed=old ^ bit, args=args, normal=normal, effect=effect))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = cpu.load_image(expected=SHA)
    m = cpu.Machine(image)
    fixtures = rows(m)
    require(len(fixtures.splitlines()) == 586, 'cases')
    rejections = [replay(m, arm=arm, value=7 if arm == 59 else '1.25', reject=tag)
                  for arm in (51, 59) for tag in (0x34, 0x106, 0x15)]
    v = Vault(image)
    vaults = []
    for missing in (False, True):
        for found in (False, True):
            for enabled in (False, True):
                for token in (0, 1):
                    actual = vault(v, found, enabled, token, missing)
                    expect = 'unwrap' if missing else 0x15 if found and (not enabled or token) else 'admitted'
                    require(actual == expect, ('vault', actual, expect))
                    vaults.append(dict(missing=missing, found=found, enabled=enabled, token=token, result=actual))
    ledger, child, legs = balances(m)
    require(len(ledger.splitlines()) == 168, "ledger cases")
    fdes, decoder = audit(m, v, child, legs)
    mutations = controls(image, decoder)
    report = dict(sha256=SHA, capstone=capstone.__version__, cases=len(fixtures.splitlines()),
                  steps=m.steps+v.steps, ledger_steps=child.steps,
                  ledger_slots={hex(k): hex(t) for k,t in legs.SLOTS.items()}, calls={hex(k): hex(t) for k, t in DIRECT.items()},
                  slots={hex(k): hex(t) for k, t in (SLOTS | DATA).items()},
                  imports={hex(k): t for k, t in IMPORTS.items()}, fdes=fdes,
                  rejections=rejections, vaults=vaults, controls=mutations)
    for name, data in [('records.json', json.dumps(report, indent=2, sort_keys=True)+'\n'), ('cases.txt', fixtures), ('balances.txt', ledger)]:
        path = HERE/name
        if args.write:
            path.write_text(data)
        require(path.read_bytes() == data.encode(), name)
    print(SHA)
    print(f'{len(ledger.splitlines())} joined ledger cases, {child.steps} ledger steps')
    print(f'USD class transfers: {len(fdes)} exact FDEs, {len(DIRECT)} direct calls, '
          f'{len(SLOTS)+len(DATA)+len(IMPORTS)} dynamic slots, {m.steps+v.steps} interpreted instructions')
    print(f'{report["cases"]} dispatch cases, {len(vaults)} vault cases, {len(rejections)} leg rejections, '
          f'{len(mutations)} changed-byte controls')

