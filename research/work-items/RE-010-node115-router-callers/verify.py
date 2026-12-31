#!/usr/bin/env python3
"""RE-010. Static caller paths with detached rows, data and call boundaries."""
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
OUT, KEY, ACT, CTX, IT, SRC, DEST, CTRL, ROW, ALIAS, PROBE, INNER = (
    EX + n*0x1000 for n in range(5, 17))
MAX = 2**64-1
EPOCH = (1970 << 13) | 0x1a
USER = bytes(range(1, 21))
OWNER = bytes(range(101, 121))
STREAM, WRAP, PRE, CORE = 0x27048a0, 0x2c69220, 0x3becda0, 0x2bda7c0
SLOTS = {0x64e4f20: 0x36c5a80, 0x64e6420: 0x36aec00, 0x64e7e98: PRE,
         0x64e8f98: 0x3d38680, 0x64e8fa0: 0x37bdec0}
IMPORTS = {0x64df508: 'memcpy'}
REAL = {0x26f6bd0, 0x26fe6d0, 0x2b6e540, 0x2b41610, 0x4717440, 0x45927a0,
        0x3ed25b0, 0x36c5a80, 0x3d38680, 0x37bdec0}
DIRECT = {
    0x2704c0c: CORE, 0x2704c54: CORE, 0x2c69574: CORE, 0x2c69744: CORE,
    0x2c71076: WRAP, 0x2c719c3: CORE,
    0x2704b6c: 0x2b6e540, 0x2704b9d: 0x26fe6d0, 0x2704cd1: 0x26f6bd0,
    0x2c6946b: 0x2b6e540, 0x2c694bf: 0x26fe6d0, 0x2c695af: 0x26f6bd0,
    0x2c692bc: 0x4717440, 0x2c692d0: 0x3ed25b0, 0x2704d7b: 0x25f77a0,
    0x2704da1: 0x2df6730, 0x2704de7: 0x28291e0,
}


def require(value, why):
    if not value:
        raise ValueError(why)


def replay(m, wrapped=False, context=0, expiry=7999, index=14, count=3, inner=2,
           clock=(EPOCH, 8, 999999), result=14, gate=15, code=0xd0,
           sequence=None, calls=0, active=0, initial=None, alias=0, n=1, prefix=2):
    mem = m.memory
    mem.reset(0x12000)
    put, read, get = mem.put_bytes, mem.read, mem.bytes_at
    put(EX, bytes(0x12000))
    mem.statics.update(SLOTS)
    mem.statics[0x64df508] = 0x64df508
    m.real = REAL | ({PRE} if context else set())
    trace = []

    def pack(p, fmt, *args):
        put(p, struct.pack('<'+fmt, *args))

    def table(ctrl, hash_value=None):
        put(ctrl, b'\xff'*32)
        if hash_value is not None:
            k = hash_value % 16
            for j in (k, k+16):
                pack(ctrl+j, 'B', hash_value >> 57)
            pack(ctrl-8*k-8, 'Q', 0)

    pack(EX, '2Q', int(sequence is not None), sequence or 0)
    pack(EX+0x50, 'Q', calls)
    pack(EX+0x60, 'iII', *clock)
    pack(EX+0x78, 'B', active)
    put(EX+0x3858, bytes(range(64)))
    put(KEY, USER)
    pack(ACT, 'Q', 0x86+index)
    pack(ACT+0x18, '3Q', count, INNER if index == 52 else inner, count)
    pack(INNER, 'Q', 0x94)
    pack(INNER+0x18, 'Q', inner)
    if index == 68:
        pack(ACT+8, 'B', 2)
    pack(ACT+0x40, 'Q', count)
    put(CTX, bytes([context])+bytes(range(32)))
    pack(EX+0x968, '9Q', 4, ROW, int(initial is not None), CTRL, 15,
         14-int(initial is not None), int(initial is not None), 0, 0)
    table(CTRL)
    if initial is not None:
        m.run(0x2b6e540, {RDI: 0, RSI: 0, RDX: KEY})
        table(CTRL, m.regs[RAX])
        pack(ROW+16, 'Q', initial)
        put(ROW+0x48, USER)
    pack(EX+0x3ca0, '7Q', 2, ALIAS, abs(alias), PROBE, 15, 12, abs(alias))
    put(ALIAS+8, (USER if alias > 0 else bytes(20))+OWNER)
    put(ALIAS+56, bytes([21])*40)
    if abs(alias) == 2:
        m.run(0x4717440, {RDI: 0, RSI: 0, RDX: KEY})
        table(PROBE, m.regs[RAX])
    pack(IT, '4Q', SRC, SRC, n, SRC+n*0x148)
    pack(IT+64, '4Q', IT+96, prefix, DEST, EX)
    put(DEST, b'\xa5'*((prefix+n)*0x168))
    for i in range(n):
        p = SRC+0x148*i
        pack(p, 'QQ', int(expiry is not None), expiry or 0)
        mem.copy(p+16, ACT, 240)
        put(p+0x100, bytes([i+73])*16 + USER + bytes([5, context])+bytes(range(34)))

    def copy(machine):
        r = machine.regs
        mem.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def preflight(machine):
        r = machine.regs
        arg = r[RDX]
        require(r[RSI] == EX+0x40c0, 'preflight base')
        require(get(arg, 16) == struct.pack('<QQ', 11, 22), 'words')
        require(get(arg+16, 64) == bytes(range(64)), 'state copy')
        require((read(arg+80, 8), read(arg+88, 8)) == (ACT, EX), 'action and exchange')
        require(get(arg+96, 20) == USER and get(arg+116, 20) ==
                (OWNER if alias > 0 else USER), 'key selection')
        require(get(arg+136, 34) == bytes([5])+get(CTX, 33), 'context copy')
        trace.append('gate')
        put(r[RDI], bytes([gate])+bytes(range(1, 128)))
        if gate == 16:
            pack(r[RDI]+16, 'H', code)

    def route(machine):
        r = machine.regs
        require(r[RSI] == EX and get(r[RDX], 20) == USER, 'router key')
        require(get(r[RCX], 240) == get(ACT, 240), 'router action')
        trace.append(f'route {read(EX+0x50,8)} {read(EX+0x78,1)}')
        pack(r[RDI], 'B', result)
        pack(r[RDI]+16, 'H', code)

    def success(machine):
        r = machine.regs
        require(r[RDX] & 255 == 5 and read(r[RSI], 1) == result, 'success inputs')
        trace.append(f'ok {result}')
        put(r[RDI], bytes([result])*40)

    def failure(machine):
        r = machine.regs
        require(r[RDX] & 255 == 5, 'error inputs')
        trace.append(f'err {read(r[RSI],2)}')
        put(r[RDI], b'\x5a'*24)

    def finish(machine):
        require(read(IT+8, 8) == SRC+n*0x148, 'unconsumed rows')
        trace.append('done')

    m.calls = {CORE: route, 0x25f77a0: failure, 0x2df6730: lambda _: None, 0x28291e0: finish}
    m.slots = {0x64df508: copy, PRE: preflight, 0x36aec00: success}
    if wrapped:
        m.run(WRAP, {RDI: OUT, RSI: EX, RDX: KEY, RCX: ACT, R8: 5, R9: 11}, (22, CTX))
        tag = read(OUT, 1)
        if not context and gate == 16:
            require(tag == 15 and get(OUT+16, 112) == struct.pack('<H', code)+bytes(range(18, 128)),
                    'error payload')
        if not context and gate < 15:
            require(get(OUT, 128) == bytes([gate])+bytes(range(1, 128)), 'reply payload')
        trace.append(f'reply {tag} {read(OUT+16,2) if tag == 15 else 0}')
    else:
        m.run(STREAM, {RDI: IT, RSI: IT+64})
        require(read(IT+96, 8) == n+prefix and get(DEST, prefix*360) == b'\xa5'*(prefix*360),
                'append position')
        for i in range(n):
            p = DEST+(i+prefix)*360
            require(get(p, 240) == get(ACT, 240), 'action copy')
            require(get(p+0x118, 20) == USER, 'key copy')
            require(get(p+0x130, 49) == bytes([i+73])*16+get(CTX, 33), 'metadata copy')
            if read(p+240, 1) == 15:
                require(get(p+248, 24) == b'\x5a'*24, 'error row')
            else:
                require(get(p+240, 40) == bytes([result])*40, 'success row')
    stored = read(EX+0x978, 8)
    require(stored in (0, 1), 'duplicate usage row')
    if stored:
        require(get(ROW+0x48, 20) == USER, 'charged key')
    return dict(events=trace, sequence=read(EX+8, 8) if read(EX, 4) == 1 else None,
                calls=read(EX+0x50, 8), active=read(EX+0x78, 1),
                usage=read(ROW+16, 8) if stored else None,
                charged=get(ROW+0x38, 12) == get(EX+0x60, 12))


def audit(m):
    image = m.image

    def read(va, size):
        pos = image.offset(va)
        return image.blob[pos:pos+size]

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
        0x27049d9, 0x2704a55, 0x2704a6a, 0x2704a74, 0x2704b1f, 0x2704b30, 0x2704b39,
        0x2704bd0, 0x2704bec, 0x2704c24, 0x2704c36, 0x2704c59, 0x2704c7e, 0x2704cd6,
        0x2704d01, 0x2704da6, 0x2704db4, 0x27049bc, 0x2704ddf,
        0x2c69344, 0x2c69416, 0x2c69424, 0x2c69434, 0x2c69443, 0x2c69456,
        0x2c6954e, 0x2c69556, 0x2c6955e, 0x2c695b4, 0x2c695d6, 0x2c696b9,
        0x2c6972f, 0x2c69733, 0x2c69749, 0x3becde8, 0x3bece08, 0x3bece0a, 0x3bece0c,
    }
    for start in sorted(REAL | {WRAP, STREAM, CORE, 0x2c70fe0, 0x2c71250} | set(DIRECT.values()) | set(SLOTS.values())):
        end = image.exact_fde(start)[1]
        body = read(start, end-start)
        ops = list(decoder.disasm(body, start))
        require(sum(op.size for op in ops) == len(body), hex(start))
        pcs = [op.address for op in ops if op.address in m.seen]
        for op in ops:
            if op.address in focus:
                sites[hex(op.address)] = dict(raw=op.bytes.hex(), text=op.mnemonic+' '+op.op_str)
        if start in REAL | {WRAP, STREAM, PRE}:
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
    for i in range(92):
        for wrap in (False, True):
            yield dict(index=i, wrapped=wrap, gate=16, count=45)
    for c in (0, 1):
        for active in (0, 1):
            for result in (0, 14, 15):
                for expiry in (None, 7999, 8000, 8001):
                    yield dict(expiry=expiry, n=2, sequence=MAX-1, calls=MAX-1,
                               context=c, active=active, result=result, initial=4)
                for alias in (0, 1, 2, -1, -2):
                    yield dict(wrapped=True, sequence=27, calls=MAX, context=c, active=active,
                               result=result, alias=alias)
    for gate in range(17):
        for alias in (0, 1, -1, 2, -2):
            yield dict(wrapped=True, gate=gate, alias=alias, calls=2, sequence=4, initial=3)
    for code in (0, 0xcf, 0xd0, 0xd1, 417):
        yield dict(wrapped=True, gate=16, code=code, alias=2, initial=11)
        yield dict(wrapped=True, gate=15, result=15, code=code, alias=1, initial=11)
    for val in (0, 1, (1 << 62)-1, 1 << 62, MAX):
        for index in (14, 24, 52, 68):
            yield dict(count=val, index=index, n=2)
            yield dict(count=val, index=index, initial=MAX-4, wrapped=True, alias=1, gate=16)
    for clock, bound in (((EPOCH, 8, 1000000), 8001), ((EPOCH, 8, 999999999), 8999),
                         (((1969 << 13) | 0x19, 8, 0), 0), ((0x1c, 9, 1), 0),
                         (((2000 << 13) | (60 << 4) | 7, 0, 0), 951782400000)):
        for expiry in sorted({max(bound-1, 0), bound, bound+1}):
            yield dict(clock=clock, expiry=expiry)
    for n in (0, 1, 3):
        yield dict(n=n, prefix=0, expiry=None)
        yield dict(n=n, prefix=1, initial=9)


def trial(m):
    import inspect
    params = inspect.signature(replay).parameters
    defaults = {k: v.default for k, v in params.items() if k != 'm'}
    rows = []
    for args in cases():
        out = replay(m, **args)
        rows.append(json.dumps(dict(**(defaults | args), expected=out), separators=(',', ':'), sort_keys=True))
    return '\n'.join(rows)+'\n'


def controls(image, decoder):
    result = []
    for site, offset, bit, args in (
            (0x2704b24, 1, 4, dict(expiry=8000)),
            (0x2704b43, -1, 1, {}),
            (0x2704b39, -1, 1, dict(count=1 << 62)),
            (0x2704bec, -1, 1, dict(expiry=None)),
            (0x2704c36, -1, 1, dict(expiry=None)),
            (0x2704c59, -1, 1, dict(expiry=None)),
            (0x2704d01, -2, 1, {}),
            (0x2704db0, -1, 1, dict(sequence=19)),
            (0x27049bc, -1, 1, dict(n=2)),
            (0x2c69344, 2, 1, dict(wrapped=True, alias=2)),
            (0x2c69424, -1, 1, dict(wrapped=True, gate=16)),
            (0x2c69434, -4, 1, dict(wrapped=True, gate=16)),
            (0x2c69456, -1, 1, dict(wrapped=True, gate=16)),
            (0x2c69556, -1, 1, dict(wrapped=True)),
            (0x2c6955e, -1, 1, dict(wrapped=True, context=1)),
            (0x2c695c7, -1, 1, dict(wrapped=True, gate=16)),
            (0x2c69733, -1, 1, dict(wrapped=True)),
            (0x2c69749, -1, 1, dict(wrapped=True)),
            (0x3bece08, -1, 1, dict(wrapped=True, context=1))):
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
    matrix = trial(machine)
    record, decoded = audit(machine)
    record['corruptions'] = controls(machine.image, decoded)
    for name, data in [('cases.jsonl', matrix), ('records.json', json.dumps(record, indent=2, sort_keys=True)+'\n')]:
        path = HERE / name
        if args.write:
            path.write_text(data)
        require(path.read_text() == data, name)
    print('RE-010 node #115', SHA)
    print(len(record['fdes']), 'exact FDEs,', len(SLOTS), 'linked slots,', len(IMPORTS), 'import')
    print(len(matrix.splitlines()), 'offline cases,', machine.steps, 'steps,',
          len(machine.seen), 'visited instructions,', len(record['corruptions']), 'rejected corruptions')
