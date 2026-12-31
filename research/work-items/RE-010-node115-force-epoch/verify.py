#!/usr/bin/env python3
"""RE-010. Interpret the epoch change with detached inputs and explicit callee boundaries."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE), str(ROOT / "tools")]
import risk_position_update115 as cpu
from risk_position_update115 import RAX, RCX, RDX, RDI, RSI
import vectors

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EX = cpu.HEAP_BASE
STORE = EX + 0x3f08
OUT, CLIENT, PAY, ROWS, HIST, MEMBERS, TMP, KEYS, ENCODED = (
    EX + n*0x1000 for n in range(5, 14))
MAX, TREE, LIMIT = 2**64-1, 1 << 63, 0xccccccccccccccc
SLOTS = {
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64e0b20: 0x1560a40,
    0x64e50e8: 0x36c93c0, 0x64e50f0: 0x36c8780, 0x64e0f70: 0x15ed960,
    0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0, 0x64e0140: 0x169e350,
    0x64e0148: 0x5cda910, 0x64e0150: 0x5cdad40, 0x64e0ad8: 0x1536a90, 0x64e2160: 0x169c890,
}
REAL = {0x2399040, 0x36c93c0, 0x4551810, 0x44e6980, 0x36c8780, 0x36cab90, 0x36c7f70, 0x422e0f0, 0x4351520, 0x455abb0,
        0x15ed960, 0x162a9a0, 0x16290d0, 0x4559a60,
        0x169e350, 0x169c190, 0x169dcc0, 0x169de60, 0x169df80, 0x169e1d0, 0x169e5a0, 0x169e650,
        0x169e6d0, 0x169c7c0, 0x169bf30, 0x169db30, 0x169da90, 0x169c890}
IMPORTS = {0x64df508: 'memcpy', 0x64dfb50: 'memcmp'}
TOP = 0x2c08ad0
SUCCESS = 0x1a2


def require(value, why):
    if not value:
        raise ValueError(why)


def replay(m, mode=3, epoch=9, nonce=17, rows=((1, 0), (2, 1)),
           missing=False, weights=(2, 1), allow=True, tree=False, count=None,
           old=7, minimum=8, post_error=True, ring=False):
    connection, message, *signers = vectors.fixture(mode, epoch, nonce)
    memory = m.memory
    memory.reset(0x11000)
    memory.put_bytes(EX, bytes(0x11000))
    memory.statics.update(SLOTS)
    for va in IMPORTS:
        memory.statics[va] = va
    memory.statics[0x64f01d8] = 0
    read = memory.read
    trace = []
    voters = set()
    blob = []
    if count is None:
        count = len(rows)

    def pack(where, fmt, *values):
        memory.put_bytes(where, struct.pack('<' + fmt, *values))

    def string(at):
        return memory.bytes_at(read(at+8, 8), read(at+16, 8))

    def alias(machine):
        memory.put_bytes(machine.regs[RDI], b'\1' + bytes([2])*20)

    def check(machine):
        r = machine.regs
        require(memory.bytes_at(r[RDX], 20) == bytes([2])*20, 'effective')
        pack(r[RDI], 'H', SUCCESS)

    def clone(machine):
        r = machine.regs
        require(r[RSI] == PAY, 'payload')
        memory.copy(r[RDI], PAY, 32)

    cursor = EX+0xe000

    def alloc(machine):
        nonlocal cursor
        r = machine.regs
        require(0 < r[RDI] <= 8192, 'allocation')
        r[RAX] = cursor
        cursor += (r[RDI]+15) & -16

    def absorb(machine):
        r = machine.regs
        word = vectors.word
        abi = word(96) + word(epoch) + word(nonce) + word(18) + b'forceIncreaseEpoch' + bytes(14)
        data = memory.bytes_at(r[RSI], r[RDX])
        require(data == abi, ('ABI', data.hex()))
        require(read(r[RDI]+208, 8) == 136 and read(r[RDI]+216, 2) == 1, 'Keccak parameters')
        memory.put_bytes(ENCODED, data)
        memory.put_bytes(r[RDI], vectors.k(data))

    def copy(machine):
        r = machine.regs
        memory.copy(r[RDI], r[RSI], r[RDX])
        r[RAX] = r[RDI]

    def agent(machine):
        r = machine.regs
        p = r[RSI]
        source = string(p)
        require(source == (b'a' if mode == 3 else b'b') and read(p+56, 8) == 1337, 'agent')
        inner = memory.bytes_at(p+24, 32)
        require(inner == connection == vectors.k(memory.bytes_at(ENCODED, 160)), 'connection')
        blob.append((source.decode(), inner.hex(), message.hex()))
        memory.put_bytes(r[RDI], b'\0' + message)

    def recover(machine):
        r = machine.regs
        require(memory.bytes_at(r[RDX], 32) == bytes.fromhex(blob[-1][2]), 'digest forwarding')
        p = r[RSI]
        v = read(p+64, 1)
        require(read(p, 32) == read(p+32, 32) == 1, 'signature layout')
        trace.append(f'recover {v}')
        if v == 2:
            pack(r[RDI], '2Q', 1, 0)
        else:
            memory.put_bytes(r[RDI], b'\0' + signers[v])

    def compare(machine):
        r = machine.regs
        a, b = (memory.bytes_at(r[k], r[RDX]) for k in (RDI, RSI))
        r[RAX] = ((a > b) - (a < b)) & MAX

    def insert(machine):
        p = machine.regs[RSI]
        key = memory.bytes_at(p+8, 32)
        require(key not in voters, 'duplicate insert')
        voters.add(key)
        trace.append(f'insert {key[0]}')
        pack(read(p, 8), '3Q', KEYS, 0, len(voters))
        memory.put_bytes(KEYS, b''.join(sorted(voters)))
        pack(KEYS+0x16a, 'H', len(voters))

    def project(machine):
        trace.append('quorum')
        p = TMP
        pack(machine.regs[RDI], '4Q', len(weights), p, 0, len(weights))
        for i, weight in enumerate(weights):
            pack(p+40*i, '32sQ', bytes([i+1])*32, weight)

    def next_key(machine):
        r = machine.regs
        it = r[RDI]
        n = read(it+64, 8)
        require(n <= len(voters), 'number of voters')
        r[RAX] = KEYS + (len(voters)-n)*32 if n else 0
        if n:
            pack(it+64, 'Q', n-1)

    def insert_epoch(machine):
        r = machine.regs
        req = minimum if missing else epoch
        require((r[RSI], r[RDX]) == (STORE, req), 'publish inputs')
        require(memory.bytes_at(r[RCX]+32, 12) == struct.pack('<III', initial_date, 70, 789),
                'snapshot time')
        trace.append(f'publish {req}')
        pack(STORE, '4Q', 1, HIST, 0, 1)
        pack(HIST, 'Q', req)
        pack(r[RDI], 'Q', TREE+1)

    def notify(machine):
        r = machine.regs
        require(r[RSI] == EX+0xc90 and r[RDX] == (minimum if missing else epoch), 'follow-up')
        trace.append(f'follow {r[RDX]}')
        pack(r[RDI], 'H', 0x9e if post_error else SUCCESS)

    def discard(machine):
        trace.append(f'discard {read(machine.regs[RDI], 2):x}')

    noop = lambda machine: None
    m.real = REAL
    m.calls = {0x2a8ab70: alias, 0x2c202b0: check, 0x2c206b0: check, 0x24ea0d0: clone,
               0x36dae30: noop, 0x3cdad90: insert_epoch, 0x36d0280: noop, 0x392ffe0: noop,
               0x3d8fae0: noop, 0x46e1cb0: agent, 0x370ee40: insert, 0x3bcb550: project, 0x37c9490: next_key,
               0x3688f90: notify, 0x2c94f00: discard}
    m.slots = {
               0x5cda910: absorb, 0x5cdad40: copy_final, 0x1536a90: recover,
               0x6355830: alloc, 0x635de30: noop, 0x64df508: copy, 0x64dfb50: compare,
               0x1560a40: noop}
    pack(EX+0xb9a, 'B', mode)
    pack(STORE+0x20, '4Q', TREE, 0, 0, 0)
    initial_date = 0xf6401a if allow else (1969 << 13) | 0x19
    pack(STORE+0x40, '3I', initial_date, 70, 789)
    pack(STORE+0x50, '3Q', 3, old, minimum)
    if tree:
        pack(STORE, '4Q', TREE, HIST, 0, 1)
        pack(HIST+0x218, 'Q', old + int(missing))
        pack(HIST+0x272, 'H', 1)
        value = HIST
    else:
        pack(STORE, '4Q', 1, HIST, 0, 1)
        pack(HIST, 'Q', old + int(missing))
        value = HIST+8
    if ring:
        pack(value, '4Q', 3, MEMBERS, 2, 2)
    else:
        pack(value, '4Q', TREE, MEMBERS, 0, 2)
        pack(MEMBERS+0x482, 'H', 2)
    for i in range(2):
        k = MEMBERS + (104*((2+i) % 3) if ring else 32*i)
        loc = k+0x54 if ring else MEMBERS+0x168+72*i+0x34
        memory.put_bytes(k, bytes([i+1])*32)
        memory.put_bytes(loc, signers[i])
    pack(PAY, '6Q', max(count, 1), ROWS, 0, count, epoch, nonce)
    for idx, (key, parity) in enumerate(rows):
        memory.put_bytes(ROWS+104*idx, bytes([key])*32 + (b'\1'+bytes(31))*2 + bytes([parity]))
    m.run(TOP, {RDI: OUT, RSI: EX, RDX: CLIENT, RCX: PAY})
    tag = read(OUT, 1)
    require(tag in (14, 15), 'outer tag')
    code = read(OUT+16, 2) if tag == 15 else SUCCESS
    if code == 0x154:
        require(read(OUT+24, 8) == epoch, 'overflow payload')
    if code == SUCCESS:
        require(read(STORE+0x60, 8) == min(MAX, (minimum if missing else epoch)+1), 'next')
        require(read(STORE+0x44, 4) == 73 and read(STORE+0x48, 4) == 789, 'new moment')
    else:
        require(read(STORE+0x60, 8) == minimum and read(STORE+0x44, 4) == 70, 'failed write')
    return hex(code), read(STORE+0x58, 8), trace, blob


def copy_final(machine):
    r = machine.regs
    require(r[RDX] == 32, 'Keccak size')
    machine.memory.copy(r[RSI], r[RDI], 32)


def cases():
    yield 'two valid distinct keys', {}, SUCCESS
    yield 'follow-up success', dict(post_error=False), SUCCESS
    yield 'zero inputs', dict(rows=()), 0x9d
    yield 'exactly two thirds', dict(rows=((1, 0),)), 0x9d
    yield 'strict majority', dict(rows=((1, 0),), weights=(3, 1)), SUCCESS
    yield 'duplicate key', dict(rows=((1, 0), (1, 0))), 0x9d
    yield 'duplicate after quorum', dict(rows=((1, 0), (2, 1), (1, 0))), SUCCESS
    yield 'recheck duplicate', dict(rows=((1, 0), (2, 1), (1, 1))), 0x12e
    yield 'recovery before key', dict(rows=((3, 2),)), 0x7e
    yield 'absent key', dict(rows=((3, 0),)), 0x98
    yield 'wrong address', dict(rows=((1, 1),)), 0x12e
    yield 'selected weight overflow', dict(weights=(MAX, 1)), 0x9d
    yield 'total weight overflow', dict(weights=(MAX, 1), rows=((1, 0),)), 0x9d
    yield 'count first', dict(count=10001, epoch=LIMIT), 0x158
    yield 'count allowed', dict(count=10000, epoch=LIMIT), 0x154
    yield 'epoch before signatures', dict(epoch=7, rows=((3, 2),)), 0x9c
    yield 'cannot publish', dict(allow=False), 0x9c
    yield 'missing selected recovery', dict(missing=True, count=10001, epoch=MAX), SUCCESS
    yield 'missing selected publication fails', dict(missing=True, allow=False), 0x9c
    yield 'bootstrap', dict(old=0, missing=True, minimum=MAX, allow=False), SUCCESS
    yield 'no bootstrap in local mode', dict(old=0, mode=0, missing=True, allow=False), 0x9c
    yield 'high epoch', dict(epoch=LIMIT-1, nonce=MAX), SUCCESS
    yield 'high active', dict(old=2**48+1, minimum=2**48+2, epoch=2**48+2), SUCCESS
    for mode in range(4):
        yield f'mode {mode}', dict(mode=mode), SUCCESS


DIRECT = {
    0x2bdac45: TOP, 0x2c08af4: 0x2a8ab70, 0x2c08d53: 0x2c202b0, 0x2c08d8c: 0x2c206b0,
    0x2c08dac: 0x2399040, 0x239909c: 0x24ea0d0, 0x239914e: 0x3688f90,
    0x36c9636: 0x36cab90, 0x36c9ca4: 0x44e6980, 0x36c9e67: 0x46e1cb0,
    0x36ca2b8: 0x36c7f70, 0x36ca2dc: 0x36cab90,
}


def audit(m):
    image = m.image

    def read(va, size):
        pos = image.offset(va)
        return image.blob[pos:pos+size]

    table = 0x609f00
    route = table + struct.unpack('<i', read(table+9*4, 4))[0]
    require(route == 0x2bdac35 and image.fde(route)[0] == 0x2bda7c0, 'arm 9')
    require(read(0x79db64, 16) == b'forceIncreaseEpo', 'name')
    require(read(0x4679d0, 12) == struct.pack('<III', 0x7fffd6de, 86399, 999999999), 'date')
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
    for start in sorted(REAL | {TOP, 0x2bda7c0} | set(DIRECT.values()) | set(SLOTS.values())):
        end = image.exact_fde(start)[1]
        body = read(start, end-start)
        ops = list(decoder.disasm(body, start))
        require(sum(op.size for op in ops) == len(body), hex(start))
        pcs = [op.address for op in ops if op.address in m.seen]
        if start in REAL | {TOP}:
            decoded.update({op.address: op for op in ops})
        records.append(dict(start=hex(start), end=hex(end), offset=image.offset(start),
                            size=len(body), sha256=hashlib.sha256(body).hexdigest(),
                            instructions=len(ops), visited=len(pcs)))
    require(m.seen <= decoded.keys(), {hex(image.fde(pc)[0]) for pc in m.seen - decoded.keys()})
    return dict(target_sha256=SHA, fdes=records, capstone=capstone.__version__, route=hex(route),
                direct={hex(k): hex(v) for k, v in DIRECT.items()},
                imports={hex(k): v for k, v in IMPORTS.items()},
                bindings={hex(k): hex(v) for k, v in SLOTS.items()},
                instructions=m.steps, visited=len(m.seen)), decoded


def controls(image, decoder):
    result = []
    for site, offset, args in (
            (0x36c95df, 3, dict(count=10000, epoch=LIMIT)),
            (0x36c96fc, 2, dict(epoch=LIMIT)),
            (0x36c972e, -1, dict(epoch=7)),
            (0x36c99c9, -1, {}),
            (0x36c9aef, -1, {}),
            (0x36c9c5f, -1, {}),
            (0x36c9d34, -1, {}),
            (0x36c9d40, -1, {}),
            (0x36c9e53, -1, {}),
            (0x36ca14d, -1, {}),
            (0x36ca2f1, -1, {}),
            (0x2399132, -1, {})):
        op = decoder[site]
        at = site + offset % op.size
        byte = op.bytes[offset]
        normal = replay(cpu.Machine(image), **args)
        corrupt = cpu.Machine(image, patches={at: byte ^ 1})
        try:
            other = replay(corrupt, **args)
        except (ValueError, cpu.Halt) as exc:
            effect = str(exc)
        else:
            require(other != normal, ('undetected', hex(site)))
            effect = str(other[:3])
        require(site in corrupt.seen, ('unvisited', hex(site)))
        result.append(dict(instruction=hex(site), address=hex(at), before=byte,
                           after=byte ^ 1, effect=effect))
    return result


def trial(m):
    rows = ['name\thistory\tmembers\tresult\tselected\ttrace\tsource_connection_digest']
    unique = {}
    for tree in (False, True):
        for ring in (False, True):
            for name, args, expected in cases():
                result = replay(m, tree=tree, ring=ring, **args)
                code, selected, trace, blob = result
                require(code == hex(expected), (name, result))
                require(unique.setdefault(name, result) == result, ('layout', name, result))
                require(len(set(blob)) <= 1, 'message drift')
                require(len(blob) == sum(x.startswith('recover ') for x in trace), 'recoveries')
                rows.append('\t'.join([name, 'tree' if tree else 'ring', 'ring' if ring else 'tree',
                                       code, str(selected), ','.join(trace),
                                       ','.join(blob[0]) if blob else '-']))
    return '\n'.join(rows)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    machine = cpu.Machine(cpu.load_image(expected=SHA))
    matrix = trial(machine)
    record, decoded = audit(machine)
    record['corruptions'] = controls(machine.image, decoded)
    for name, data in [('cases.tsv', matrix), ('records.json', json.dumps(record, indent=2, sort_keys=True)+'\n')]:
        path = HERE / name
        if args.write:
            path.write_text(data)
        require(path.read_text() == data, name)
    print('RE-010 node #115', SHA)
    print(len(record['fdes']), 'exact FDEs,', len(SLOTS), 'linked slots,', len(IMPORTS), 'imports')
    print(len(matrix.splitlines())-1, 'offline cases,', machine.steps, 'steps,',
          len(machine.seen), 'visited instructions,', len(record['corruptions']), 'rejected corruptions')
