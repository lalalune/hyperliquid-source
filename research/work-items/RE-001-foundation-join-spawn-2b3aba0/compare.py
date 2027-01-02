"""Tokio dependency evidence for the slow-state join path on node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone
import context

sys.path.insert(0, 'research/work-items/RE-001-foundation-marker-join-2b19ea0')
from replay_join import (c, digest, discard, eh_frame_records, rebuild, resolve,
                         spawn, symbol, unwind)

HERE = Path(__file__).resolve().parent
START, READ, TABLE = 0x2b3aba0, 0x2b16700, 0x6449fb0
CAPTURE, STATE, CELL, STAGE = 0x2a9fba0, 0x2ac3a80, 0x2ab1410, 0x2aaf100
FREE, PANIC, RESUME, COPY = 0x64df4a0, 0x64df4c0, 0x63f0a50, 0x64df508
EDGES = {
    START: [0x64e0848, 0x64e16c0, COPY, TABLE, 0x64df590, COPY, 0x64e7718,
            0x64dfdc8, 0x64dfdb8, 0x64df490, 0x64df4b0, 0x431a60, 0x64df6b8,
            PANIC, CAPTURE, 0x2ab0780, PANIC, CELL, 0x2ab55b0, RESUME, PANIC, PANIC],
    READ: [0x64dfe80, COPY, FREE, STATE, 0x6068d2, 0x644a460, 0x64df6b8, FREE,
           RESUME, STAGE, RESUME, PANIC],
    STAGE: [FREE, CAPTURE, STATE, FREE, RESUME],
    CELL: [STAGE if v == discard.STAGE else v for v in discard.INNER[0x2aae3b0]],
}
SLOTS = [0x2b1df60, 0x2b2d620, 0x2b2d0d0, READ, 0x2b18da0, 0x2b181b0, 0x2b2ddc0]
TOKENS = {CAPTURE: 'worker..wide..', STATE: 'boxed..Box$LT$worker..State',
          STAGE: 'core..Stage', CELL: 'core..Cell', 0x2ab8fe0: 'core..Trailer'}
GOT = {**spawn.TASK_GOT, 0x64dfdc0: (0x5ce8580, 'drop_slow')}


def callers(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if not (t.read(0x60601e, 27) == b'initial_slow_state_for_join'):
        raise AssertionError()
    if not (t.read(t.rel[0x6447158], 14) == b'base/src/lu.rs'):
        raise AssertionError()
    if not (struct.unpack('<QII', t.read(0x6447160, 16)) == (14, 116, 5)):
        raise AssertionError()
    for start, expected in [
        (0x2b41b70, {0x2b425bd: 0x60601e, 0x2b425f3: 'mov edx, 0x350',
                     0x2b425fe: COPY, 0x2b42612: 0x6447158,
                     0x2b4261c: 'call 0x2b3aba0', 0x2b42621: 'mov qword ptr [rbx + 0x3f0], rax',
                     0x2b4262c: 'lea r15, [rbx + 0x3f0]', 0x2b4263b: 'mov rsi, r15',
                     0x2b42641: 'call 0x2e4aae0', 0x2b42697: 'call qword ptr [rax + 0x20]'}),
        (0x2e4aae0, {0x2e4ab71: 'mov rax, qword ptr [rdi + 0x10]',
                     0x2e4ab7a: 'call qword ptr [rax + 0x18]'}),
        (SLOTS[0], {0x2b1e108: 'mov qword ptr [rcx + 0x40], 2',
                    0x2b1e110: 'cmp rax, 2', 0x2b1e12e: 'mov edx, 0x348',
                    0x2b1e181: 'mov edx, 0x350'}),
        (CAPTURE, {0x2a9fba7: 'mov rdi, qword ptr [rdi + 0x320]', 0x2a9fbae: 'call 0x2ac3a80',
                   0x2a9fbb3: 'lea rdi, [rbx + 0x328]', 0x2a9fbbf: 'mov rax, qword ptr [rbx + 0x30]',
                   0x2a9fbc3: 'lock dec qword ptr [rax]', 0x2a9fbd3: 'add rbx, 0x40'})]:
        ins = {i.address: i for i in md.disasm(target.body(start), start)}
        for addr, want in expected.items():
            i = ins[addr]
            print(hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)
            if isinstance(want, int):
                if not ('rip' in i.op_str and resolve(addr, i.bytes, i.size-4) == want):
                    raise AssertionError()
            else:
                if not (i.mnemonic+' '+i.op_str == want):
                    raise AssertionError()


def method_table(t, funcs, defs, sym):
    o, s = defs[sym.name]
    j = s['st_shndx']
    if not (s['st_size'] == 80 and s['st_value'] == 0):
        raise AssertionError()
    if not (o.bytes(j) == t.read(TABLE, 80) == bytes(56)+struct.pack('<3Q', 912, 32, 48)):
        raise AssertionError()
    if not (sorted(o.relocs[j]) == list(range(0, 56, 8))):
        raise AssertionError()
    for i, (addr, (_, role)) in enumerate(zip(SLOTS, spawn.SLOTS, strict=True)):
        k, ref, a = o.relocs[j][i*8]
        key = symbol(o, ref)
        if not (k == 1 and a == 0 and t.rel[TABLE+i*8] == addr and addr in t.fde):
            raise AssertionError()
        if not ('::raw::'+role+'::' in c.demangle([key])[0]):
            raise AssertionError()
        print('slot', hex(TABLE+i*8), hex(addr), role, key)
        if addr == READ:
            wrap, fn = funcs[key]
            if not (fn[1] == b'\xe9'+bytes(4)):
                raise AssertionError()
            (off, kind, sym, add), = fn[2]
            if not ((off, kind, add) == (1, 4, -4)):
                raise AssertionError()
            reader = symbol(wrap, sym)
            if not ('harness' in reader and 'try_read_output' in reader):
                raise AssertionError()
    return reader


def controls(t, va, code, body, fields):
    edges = EDGES[va]

    def valid(buf):
        return (len(buf) == len(body) and
                [resolve(va, buf, r['offset']) for r in fields] == edges and
                c.byte_progress.compare(body, buf, fields)['relocation_qualified'])

    if not (valid(code) and not valid(code[1:]) and not valid(code+b'\0')):
        raise AssertionError()
    if not (not valid(t.read(va+1, len(code)))):
        raise AssertionError()
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        if not (not valid(bad)):
            raise AssertionError()
    changes = {START: [(TABLE, 0x6449740), (CELL, 0x2aaf040)],
               READ: [(STAGE, 0x2aade80), (STATE, CAPTURE)]}
    for old, new in changes[va]:
        off = fields[edges.index(old)]['offset']
        bad = bytearray(code)
        struct.pack_into('<i', bad, off, new-va-off-4)
        if not (c.byte_progress.compare(body, bad, fields)['relocation_qualified'] and not valid(bad)):
            raise AssertionError()
        print('rejected', hex(va+off), hex(new))
    print('rejected shift, short, long and', len(code), 'single-bit flips')


def compare(t, target, frames, path):
    funcs, defs = discard.objects(path)
    key, = [k for k, (_, f) in funcs.items() if '14spawn_blocking' in k and len(f[1]) == 732]
    keys = {START: key}
    rows, bodies = [], {}
    for va in [START, READ, STAGE, CELL]:
        o, fn = funcs[keys[va]]
        body, code = fn[1], target.body(va)
        f = frames[va]
        if not (len(body) == len(code) == f['end']-va):
            raise AssertionError()
        print(hex(va), len(code), digest(body), digest(code))
        rel = c.rows_for(fn)
        for r, (i, k, sym, add), dst in zip(rel, fn[2], EDGES[va], strict=True):
            key = symbol(o, sym)
            label = c.demangle([key])[0].split('.llvm.')[0]
            if not (add == -4 and resolve(va, code, i) == dst):
                raise AssertionError()
            if dst == TABLE:
                if not (k == 2):
                    raise AssertionError()
                keys[READ] = method_table(t, funcs, defs, sym)
                label = 'blocking task table'
            elif dst == 0x431a60:
                if not (k == 2 and sym['st_size'] == 33):
                    raise AssertionError()
                off = sym['st_value']
                literal = o.bytes(sym['st_shndx'])[off:off+33]
                if not (literal == t.read(dst, 33) == b"\x1eOS can't spawn worker thread: \xc0\0"):
                    raise AssertionError()
                label = literal.hex()
            elif dst in (0x6068d2, 0x644a460):
                if not (k == 2):
                    raise AssertionError()
                label = spawn.data_label(t, o, sym, defs, dst)
            elif dst == COPY:
                if not (k == 9 and target.imports[dst] == label == 'memcpy'):
                    raise AssertionError()
            elif dst in GOT:
                ptr, token = GOT[dst]
                if not (k == 9 and t.rel[dst] == ptr and token in label):
                    raise AssertionError()
            elif dst == RESUME:
                if not (k == 4 and label == target.plt_import(dst) == '_Unwind_Resume'):
                    raise AssertionError()
            elif dst in (0x2ab0780, 0x2ab55b0):
                if not (k == 4):
                    raise AssertionError()
                spawn.cleanup(target, {key: [funcs[key][1]]}, key, dst)
            else:
                if not (k == 4 and TOKENS[dst] in key and dst in t.fde):
                    raise AssertionError()
                if dst in (STAGE, CELL):
                    if not ('worker..wide..' in key):
                        raise AssertionError()
                saved = keys.setdefault(dst, key)
                if not (saved.split('.llvm.')[0] == key.split('.llvm.')[0]):
                    raise AssertionError()
                if dst in (STATE, CAPTURE, STAGE):
                    sub, = [x for x in o.funcs if x[0] == key and x[3] == sym['st_shndx']]
                    print('local helper', hex(dst), len(sub[1]), 'target', t.fde[dst]-dst)
                    if va == READ and dst == STAGE:
                        if not (funcs[key][0] is o and funcs[key][1] == sub):
                            raise AssertionError()
            r['symbol'] = label
            print(hex(va+i), k, add, hex(dst), label)
        stats = c.byte_progress.compare(body, code, rel)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        if va in (START, READ):
            controls(t, va, code, body, rel)
            lsda = unwind(t, f, o, fn)
            print('FDE', hex(f['fde']), 'LSDA', hex(f['lsda']), len(lsda)//2, lsda)
            rows.append(dict(start=va, end=f['end'], component='foundation', dependency='vendored-crates',
                             symbol='Slow-state join '+c.demangle([fn[0]])[0], body_sha256=digest(body),
                             target_body_sha256=digest(code), relocations=rel, exception_table=lsda,
                             destinations=list(map(hex, EDGES[va])), **{x: f[x] for x in ('cie','fde','lsda')}, **stats))
            bodies[va] = body
    rows.reverse()
    rows[0]['offset'], rows[1]['offset'] = 0, len(bodies[READ])
    pool = bodies[READ]+bodies[START]
    doc = dict(target_sha256=c.SHA, windows_total=2, bytes_total=len(pool), task_slots=SLOTS,
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    return pool, json.dumps(doc, indent=2).encode()+b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--plain', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (len({d.resolve() for d in [*args.dirs, args.plain]}) == 3):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print(c.SHA)
    cies, fs = eh_frame_records(t.raw)
    frames = {f['start']: f for f in fs}
    for va in (START, READ):
        if not (cies[frames[va]['cie']]['personality_slot'] == 0x64efa28):
            raise AssertionError()
    callers(t, target)
    context.verify(t, target)
    a, b = [compare(t, target, frames, d) for d in args.dirs]
    if not (a == b):
        raise AssertionError()
    funcs, _ = discard.objects(args.plain)
    plain, = [f for k, (_, f) in funcs.items() if '14spawn_blocking' in k and len(f[1]) == 732]
    if not (plain[1] == a[0][379:]):
        raise AssertionError()
    miss, = [f for k, (_, f) in funcs.items() if 'try_read_output' in k and len(f[1]) == 372]
    print('plain capture, same spawn, short reader', len(miss[1]), digest(miss[1]))
    for filename, buf in zip(('bodies.bin', 'census.json'), a):
        if args.write:
            (HERE/filename).write_bytes(buf)
        if not ((HERE/filename).read_bytes() == buf):
            raise AssertionError()
        print(filename, digest(buf))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
