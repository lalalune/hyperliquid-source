"""Tokio dependency evidence for the snapshot page path on node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-foundation-marker-join-2b19ea0')
from replay_join import (c, digest, discard, eh_frame_records, rebuild, resolve,
                         spawn, symbol, unwind)

HERE = Path(__file__).resolve().parent
START, READ, TABLE = 0x2b3ccc0, 0x2b15920, 0x6449650
CAPTURE, RESULT, CELL, STAGE = 0x2aae4e0, 0x2aac2e0, 0x2ab55e0, 0x2ab1c00
FREE, PANIC, RESUME, COPY = 0x64df4a0, 0x64df4c0, 0x63f0a50, 0x64df508
EDGES = {
    START: [0x64e0848, 0x64e16c0, TABLE, 0x64df590, COPY, 0x64e7718,
            0x64dfdc8, 0x64dfdb8, 0x64df490, 0x64df4b0, 0x431a60, 0x64df6b8,
            PANIC, CAPTURE, 0x2ab0780, PANIC, CELL, 0x2ab55b0, RESUME, PANIC, PANIC],
    READ: [0x64dfe80, RESULT, 0x6068d2, 0x644a460, 0x64df6b8, RESUME, STAGE, RESUME, PANIC],
    STAGE: [RESULT, FREE, 0x64e7298],
    CAPTURE: [FREE, 0x64e7298],
}
SLOTS = [0x2b20040, 0x2b2d620, 0x2b2d120, READ, 0x2b1a6d0, 0x2b18230, 0x2b2eae0]
TOKENS = {CAPTURE: 'worker..page..', RESULT: 'worker..Diagnostic', STAGE: 'core..Stage', CELL: 'core..Cell'}
GOT = {**spawn.TASK_GOT, 0x64e7298: (0x5a8c980, 'drop_slow')}


SHUT, SET, COMPLETE = 0x2b2eae0, 0x2b30ad0, 0x2b348a0
EDGES[SHUT] = [SET, SET, COMPLETE, CELL, FREE, 0x94cff5, 0x64c5f20,
               0x64df730, FREE, RESUME, 0x64dfe88, 0x64dfe90, -0x460, -0x458]
EDGES[SET] = [-0x1130, 0x5cdf410, 0x64e0510, FREE, 0x64e7298, RESULT,
              0x5cdf410, 0x64e0510, STAGE, 0x64e18e0, RESUME, PANIC]
TOKENS.update({SET: '9set_stage', COMPLETE: '8complete'})


CORE = 0x2ab1fe0
EDGES[CORE] = [FREE, 0x64e7298, RESULT]


def core_unwind(t, f, obj, fn):
    # The CoreStage destructor has no personality or exception table.
    i, = [i for i, section in enumerate(obj.sections) if section.name == '.eh_frame']
    rel = obj.relocs[i]
    loc, = [x for x, (k, s, add) in rel.items() if (k, s['st_shndx'], add) == (2, fn[3], 0)]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start+4)[0]
    if not (f['lsda'] is None and raw[cie:cie+24] == t.read(f['cie'], 24)):
        raise AssertionError()
    if not (raw[cie+8:cie+12] == b'\x01zR\0'):
        raise AssertionError()
    if not ([x for x in rel if start <= x < start+64] == [loc]):
        raise AssertionError()
    if not (not any(cie <= x < cie+24 for x in rel)):
        raise AssertionError()
    expected = t.read(f['fde'], 64)
    got = raw[start:start+64]
    if not (got[:4] == expected[:4] == struct.pack('<I', 60)):
        raise AssertionError()
    if not (got[12:] == expected[12:]):
        raise AssertionError()
    if not (f['fde']+4-struct.unpack_from('<I', expected, 4)[0] == f['cie']):
        raise AssertionError()
    if not (f['fde']+8+struct.unpack_from('<i', expected, 8)[0] == CORE):
        raise AssertionError()
    print('zR CIE', hex(f['cie']), raw[cie:cie+24].hex())
    print('object FDE', got.hex(), 'target FDE', expected.hex())
    return ''


def destination(va, code, field):
    off = field['offset']
    if field['type'] in (22, 23):
        return struct.unpack_from('<i', code, off)[0]
    return resolve(va, code, off)


def shutdown(t, target, frames, directory, slot_keys):
    funcs, defs = discard.objects(directory)
    keys = {SHUT: slot_keys[-1]}
    o, fn = funcs[keys[SHUT]]
    # With one unit, the table and its raw methods are local to this object.
    j, = [j for j, refs in o.relocs.items()
          if 48 in refs and symbol(o, refs[48][1]) == keys[SHUT]]
    if not (o.bytes(j) == t.read(TABLE, 80)):
        raise AssertionError()
    if not (sorted(o.relocs[j]) == list(range(0, 56, 8))):
        raise AssertionError()
    for i, (name, addr) in enumerate(zip(slot_keys, SLOTS, strict=True)):
        k, s, add = o.relocs[j][8*i]
        if not ((k, add) == (1, 0) and t.rel[TABLE+8*i] == addr):
            raise AssertionError()
        if not (symbol(o, s).removeprefix('unlikely.') == name.removeprefix('unlikely.')):
            raise AssertionError()
        print('local slot', hex(TABLE+8*i), hex(addr), symbol(o, s))
    entries = []
    for va in (SHUT, SET, CORE):
        obj, fn = funcs[keys[va]]
        body, code, f = fn[1], target.body(va), frames[va]
        if not (obj is o and len(body) == len(code) == f['end']-va):
            raise AssertionError()
        print(hex(va), len(body), digest(body), digest(code))
        rel = c.rows_for(fn)
        for r, (i, k, sym, add), dst in zip(rel, fn[2], EDGES[va], strict=True):
            key = symbol(obj, sym)
            label = c.demangle([key])[0].split('.llvm.')[0]
            if k == 22:
                if not (add == -4 and dst == -0x1130 and 'context::CONTEXT' in label):
                    raise AssertionError()
                r['relaxation'] = 'gottpoff-ie-le'
            elif k == 23:
                if not ('LOCAL_PANIC_COUNT' in label and dst == -0x460 + add):
                    raise AssertionError()
                r['tls_offset'] = -0x460
            else:
                if not (add == -4):
                    raise AssertionError()
                if k == 2:
                    if not (dst in (0x94cff5, 0x64c5f20, 0x5cdf410)):
                        raise AssertionError()
                    label = spawn.data_label(t, obj, sym, defs, dst)
                elif k == 9:
                    ptr, token = GOT[dst]
                    if not (t.rel[dst] == ptr and token in label):
                        raise AssertionError()
                elif dst == RESUME:
                    if not (k == 4 and label == target.plt_import(dst) == '_Unwind_Resume'):
                        raise AssertionError()
                else:
                    if not (k == 4 and TOKENS[dst] in key and dst in t.fde):
                        raise AssertionError()
                    if not (keys.setdefault(dst, key) == key):
                        raise AssertionError()
            r['symbol'] = label
            if not (destination(va, code, r) == dst):
                raise AssertionError()
            print(hex(va+i), k, add, hex(dst), label)
        stats = c.byte_progress.compare(body, code, rel)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        controls(t, va, code, body, rel)
        if va == SHUT:
            cell_obj, cell = funcs[keys[CELL]]
            s, = [s for off, k, s, add in cell[2] if (off, k, add) == (185, 4, -4)]
            keys[CORE] = symbol(cell_obj, s)
            if not ('CoreStage' in keys[CORE] and 'worker..page' in keys[CORE]):
                raise AssertionError()
            if not (resolve(CELL, target.body(CELL), 185) == CORE):
                raise AssertionError()
        if va == CORE:
            lsda = core_unwind(t, f, obj, fn)
            if not (body != funcs[keys[STAGE]][1][1]):
                raise AssertionError()
        else:
            lsda = unwind(t, f, obj, fn)
            print('FDE', hex(f['fde']), 'LSDA', hex(f['lsda']), len(lsda)//2, lsda)
        dep = 'rust-core' if va == CORE else 'vendored-crates'
        row = dict(start=va, end=f['end'], component='foundation', dependency=dep,
                   symbol='Snapshot page '+c.demangle([fn[0]])[0], body_sha256=digest(body),
                   target_body_sha256=digest(code), relocations=rel, exception_table=lsda,
                   destinations=list(map(hex, EDGES[va])), **{x: f[x] for x in ('cie','fde','lsda')}, **stats)
        entries.append((row, body))

    # Compare uncredited local helpers. Require the same symbols at shared edges.
    for va, links in [(COMPLETE, {84: SET, 233: CELL}), (CELL, {102: RESULT}),
                      (STAGE, {27: RESULT}), (RESULT, {})]:
        obj, fn = funcs[keys[va]]
        code = target.body(va)
        print('shutdown helper', hex(va), len(fn[1]), len(code), digest(fn[1]), digest(code))
        if va == RESULT:
            if not ((len(fn[1]), len(code)) == (152, 291)):
                raise AssertionError()
            continue
        rel = c.rows_for(fn)
        for r, (i, k, s, add) in zip(rel, fn[2], strict=True):
            if k == 23:
                r['tls_offset'] = -0x460
                if not (destination(va, code, r) == -0x460 + add):
                    raise AssertionError()
        if not (c.byte_progress.compare(fn[1], code, rel)['relocation_qualified']):
            raise AssertionError()
        for i, dst in links.items():
            s, = [s for off, k, s, add in fn[2] if (off, k, add) == (i, 4, -4)]
            if not (symbol(obj, s) == keys[dst] and resolve(va, code, i) == dst):
                raise AssertionError()
            print('same local symbol', hex(va+i), hex(dst))
    return entries


def callers(t, target):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if not (t.read(0x605be2, 19) == b'write_evm_kvs_batch'):
        raise AssertionError()
    if not (t.read(t.rel[0x6447158], 14) == b'base/src/lu.rs'):
        raise AssertionError()
    if not (struct.unpack('<QII', t.read(0x6447160, 16)) == (14, 116, 5)):
        raise AssertionError()
    for start, expected in [
        (0x2ae27c0, {0x2ae2c25: 0x605be2, 0x2ae2c72: 0x6447158,
                     0x2ae2c7e: 'call 0x2b3ccc0', 0x2ae2c83: 'mov qword ptr [rbx + 0xd8], rax',
                     0x2ae2c92: 'lea rbp, [rbx + 0xd8]', 0x2ae2c9e: 'mov rsi, rbp',
                     0x2ae2ca4: 'call 0x2e4b110', 0x2ae2caf: 'cmp r15b, 0x46'}),
        (0x2e4b110, {0x2e4b127: 'mov byte ptr [rsp + 0x10], 0x46',
                     0x2e4b1a1: 'mov rax, qword ptr [rdi + 0x10]',
                     0x2e4b1aa: 'call qword ptr [rax + 0x18]',
                     0x2e4b1ad: 'cmp byte ptr [rsp + 0x10], 0x46'}),
        (RESULT, {0x2aac2ef: 'cmp eax, 0x45', 0x2aac2f4: 'cmp eax, 0x44',
                  0x2aac320: 'add r12, 0x20'})]:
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
    if not (o.bytes(j) == t.read(TABLE, 80) == bytes(56)+struct.pack('<3Q', 136, 32, 48)):
        raise AssertionError()
    if not (sorted(o.relocs[j]) == list(range(0, 56, 8))):
        raise AssertionError()
    names = []
    for i, (addr, (_, role)) in enumerate(zip(SLOTS, spawn.SLOTS, strict=True)):
        k, ref, a = o.relocs[j][i*8]
        key = symbol(o, ref)
        if not (k == 1 and a == 0 and t.rel[TABLE+i*8] == addr and addr in t.fde):
            raise AssertionError()
        if not ('::raw::'+role+'::' in c.demangle([key])[0]):
            raise AssertionError()
        names.append(key)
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
    return reader, names


def controls(t, va, code, body, fields):
    edges = EDGES[va]

    def valid(buf):
        if len(buf) != len(body) or [destination(va, buf, r) for r in fields] != edges:
            return False
        try:
            return c.byte_progress.compare(body, buf, fields)['relocation_qualified']
        except ValueError:
            # The comparator rejects malformed TLS instruction sequences.
            return False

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
               READ: [(STAGE, 0x2aade80), (RESULT, CAPTURE)],
               SHUT: [(SET, 0x2b30e30), (COMPLETE, 0x2b34500)],
               SET: [(STAGE, 0x2aade80), (RESULT, CAPTURE)],
               CORE: [(RESULT, CAPTURE), (0x64e7298, 0x64dfdc0)]}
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
    key, = [k for k, (_, f) in funcs.items() if '14spawn_blocking' in k and len(f[1]) == 725]
    keys = {START: key}
    rows, bodies = [], {}
    for va in [START, READ, STAGE, CAPTURE]:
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
                keys[READ], names = method_table(t, funcs, defs, sym)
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
                    if not ('worker..page..' in key):
                        raise AssertionError()
                saved = keys.setdefault(dst, key)
                if not (saved.split('.llvm.')[0] == key.split('.llvm.')[0]):
                    raise AssertionError()
                if dst == CELL:
                    print('Cell length', len(funcs[key][1][1]), 'target', t.fde[dst]-dst)
                if dst in (RESULT, CAPTURE, STAGE):
                    sub, = [x for x in o.funcs if x[0] == key and x[3] == sym['st_shndx']]
                    print('local helper', hex(dst), len(sub[1]), 'target', t.fde[dst]-dst)
                    if dst == CAPTURE or va == READ and dst == STAGE:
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
                             symbol='Snapshot page '+c.demangle([fn[0]])[0], body_sha256=digest(body),
                             target_body_sha256=digest(code), relocations=rel, exception_table=lsda,
                             destinations=list(map(hex, EDGES[va])), **{x: f[x] for x in ('cie','fde','lsda')}, **stats))
            bodies[va] = body
    entries = [(r, bodies[r['start']]) for r in rows]
    entries.extend(shutdown(t, target, frames, path.parent/'shutdown-180', names))
    rows, pool = [], b''
    for row, body in sorted(entries, key=lambda item: item[0]['start']):
        row['offset'] = len(pool)
        pool += body
        rows.append(row)
    doc = dict(target_sha256=c.SHA, windows_total=len(rows), bytes_total=len(pool), task_slots=SLOTS,
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    return pool, json.dumps(doc, indent=2).encode()+b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--short', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (len({d.resolve() for d in [*args.dirs, args.short]}) == 3):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print(c.SHA)
    cies, fs = eh_frame_records(t.raw)
    frames = {f['start']: f for f in fs}
    for va in (START, READ, SHUT, SET):
        if not (cies[frames[va]['cie']]['personality_slot'] == 0x64efa28):
            raise AssertionError()
    callers(t, target)
    a, b = [compare(t, target, frames, d) for d in args.dirs]
    if not (a == b):
        raise AssertionError()
    funcs, _ = discard.objects(args.dirs[1].parent/'shutdown-160')
    key, = [k for k, (_, f) in funcs.items() if '3raw8shutdown' in k and len(f[1]) == 313]
    if not (key in discard.objects(args.dirs[1].parent/'shutdown-180')[0]):
        raise AssertionError()
    miss = funcs[key][1]
    if not (miss[1][0xad] == 0xe9 and target.body(SHUT)[0xa3] == 0xe8):
        raise AssertionError()
    print('threshold 160 tail jump at +173, shutdown 313 vs 314', digest(miss[1]))
    funcs, _ = discard.objects(args.short)
    short, = [f for k, (_, f) in funcs.items() if '14spawn_blocking' in k and len(f[1]) == 725]
    if not (short[1] == a[0][-725:]):
        raise AssertionError()
    miss, = [f for k, (_, f) in funcs.items() if 'try_read_output' in k and len(f[1]) == 341]
    offset = next(row['offset'] for row in json.loads(a[1])['windows'] if row['start'] == READ)
    reader = a[0][offset:offset+341]
    if not ((miss[1][161], reader[161]) == (69, 70)):
        raise AssertionError()
    if not ([i for i, (x,y) in enumerate(zip(miss[1], reader, strict=True)) if x != y] == [161]):
        raise AssertionError()
    neg = c.byte_progress.compare(miss[1], target.body(READ), c.rows_for(miss))
    if not (neg['non_relocation_difference_offsets'] == [161] and not neg['relocation_qualified']):
        raise AssertionError()
    print('67 variants, equal spawn, reader +161 has 69 instead of 70', digest(miss[1]))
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
