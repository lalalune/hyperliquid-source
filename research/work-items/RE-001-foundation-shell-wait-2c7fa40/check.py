"""Compare the three nested shell wait futures and audit the two poll destinations."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, eh_frame_records, rebuild, unwind

HERE = Path(__file__).resolve().parent
START, PEER = 0x2c7fa40, 0x2a91280
GOT = {
    0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264,
    0x64e1360: 0x1681e80, 0x64e1368: 0x1681e60, 0x64df4c0: 0x1680cab,
}
TABLES = {0x1e: 0, 0x6b: 16, 0x21d: 32}
LOCATIONS = [('lu', 116, 5), ('shell', 48, 49), ('shell', 126, 52), ('lu', 111, 16)]


def digest(data):
    return sha256(data).hexdigest()


def bindings(a):
    if a == START:
        table, spawn, outer, inner, block = 0x60afb0, 0x644dbe0, 0x644dc70, 0x644dc88, 0x644dbf8
        finish, drop_block, drop_inner = 0x2c7f720, 0x2c93260, 0x2ca6960
    else:
        if not (a == PEER):
            raise AssertionError()
        table, spawn, outer, inner, block = 0x603388, 0x6447158, 0x64472a0, 0x64472b8, 0x6447170
        finish, drop_block, drop_inner = 0x2a90e10, 0x2aaab40, 0x2ac30e0
    return [
        table, table+16, 0x64df480, 0x64df508, 0x451330, spawn, 0x2b3c9d0, 0x2e4adb0,
        finish, 0x64df4a0, table+32, outer, 0x64e1360, outer, 0x64e1368, 0x64df498,
        inner, 0x64e1360, inner, 0x64e1368, block, 0x64e1360, block, 0x64e1368,
        drop_block, drop_inner, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x64df4c0, 0x64df4c0,
    ]


def extract(directory):
    entries, functions, objects = [], {}, []
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('foundation_spawn_wrapper-*.foundation_spawn_wrapper.*rcgu.o')):
        obj = c.Obj(path)
        objects.append(obj)
        for fn, name in zip(obj.funcs, c.demangle([f[0] for f in obj.funcs])):
            functions.setdefault(fn[0], []).append(fn)
            if '::poll::<foundation_spawn_wrapper::wait::' in name:
                entries.append((obj, fn, name))
    entry, = entries
    return *entry, functions, objects


def resolve(a, data, off):
    return a + off + 4 + struct.unpack_from('<i', data, off)[0]


def helper(target, functions, name, va):
    fn, = functions[name]
    src, ref, rel = fn[1], target.body(va), c.rows_for(fn)
    record = dict(compiled=len(src), target=len(ref), compiled_sha256=digest(src),
                  target_sha256=digest(ref))
    if len(src) in (62, 69):
        if not (len(ref) == len(src)):
            raise AssertionError()
        if not (rel == [dict(offset=57 if len(src) == 62 else 36, type=9,
                            addend=-4, symbol='_rjem_sdallocx')]):
            raise AssertionError()
        if not (resolve(va, ref, rel[0]['offset']) == 0x64df4a0):
            raise AssertionError()
        stats = c.byte_progress.compare(src, ref, rel)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        record.update(raw=stats['raw_equal_bytes'], outside=stats['equal_non_relocation_bytes'],
                      slot='0x64df4a0')
    else:
        if not ((len(src), len(ref)) in [(879, 742), (362, 327), (292, 227)]):
            raise AssertionError()
    print('helper', hex(va), len(src), len(ref), record.get('raw'), record.get('outside'))
    return record


def diagnostics(target):
    source = Path('research/work-items/RE-001-node115-exact-copy-registration/strict.json')
    audit = json.loads(source.read_bytes())
    if not (audit['target_sha256'] == c.SHA):
        raise AssertionError()
    for va in (0x2c7f720, 0x2a90e10):
        row, = [r for r in audit['records'] if r['start'] == va]
        if not (row['origin_start'] == 0x29b0880):
            raise AssertionError()
        ref = target.body(va)
        src = row['source']
        offset = src['offset']
        code = Path(src['path']).read_bytes()[offset:offset+src['length']]
        if not (digest(ref) == row['target_body_sha256'] and digest(code) == src['body_sha256']):
            raise AssertionError()
        fields = row['relocations']
        if not (len(fields) == 10 and len(code) == len(ref) == 227):
            raise AssertionError()
        covered = set()
        for field, (i, _, old, dest) in zip(fields, row['referents'], strict=True):
            if not (i == field['offset'] and field['addend'] == -4):
                raise AssertionError()
            if not (resolve(va, ref, i) == dest and resolve(0x29b0880, target.body(0x29b0880), i) == old):
                raise AssertionError()
            covered.update(range(i, i+4))
        if not (len(covered) == 40 and all(x == y or i in covered for i, (x, y) in enumerate(zip(code, ref)))):
            raise AssertionError()
        print('archive diagnostic', hex(va), sum(x == y for x, y in zip(code, ref)), 'raw, 187/187')


def task_table(t, target, build):
    obj, fn, _, functions, objects = build
    spawn, = functions[fn[2][6][2].name]
    symbol, = [sym.name for i, k, sym, add in spawn[2] if i == 0x147 and k == 2 and add == -4]
    table, idx = next((ob, s['st_shndx']) for ob in objects
                      for s in ob.st.iter_symbols()
                      if s.name == symbol and isinstance(s['st_shndx'], int))
    base = 0x6449b00
    if not (resolve(0x2b3c9d0, target.body(0x2b3c9d0), 0xba) == base):
        raise AssertionError()
    if not (len(table.bytes(idx)) == 80 and table.bytes(idx)[56:] == t.read(base+56, 24)):
        raise AssertionError()
    if not (struct.unpack('<QQQ', table.bytes(idx)[56:]) == (96, 32, 48)):
        raise AssertionError()
    slots = [0x2b1d460, 0x2b2d620, 0x2b2d580, 0x2b15630, 0x2b19230, 0x2b17ab0, 0x2b2f8d0]
    if not (sorted(table.relocs[idx]) == list(range(0, 56, 8))):
        raise AssertionError()
    for i, va in enumerate(slots):
        kind, sym, add = table.relocs[idx][8*i]
        if not (kind == 1 and add == 0 and t.rel[base+8*i] == va):
            raise AssertionError()
        key = sym.name or table.sections[sym['st_shndx']].name.removeprefix('.text.')
        name = c.demangle([key])[0].split('::raw::')[1].split('::')[0]
        if not (name == ['poll', 'schedule', 'dealloc', 'try_read_output',
                        'drop_join_handle_slow', 'drop_abort_handle', 'shutdown'][i]):
            raise AssertionError()
        entry, = functions[key]
        ref = target.body(va)
        print('task', hex(base+i*8), hex(va), name, len(entry[1]), len(ref))
        if name == 'schedule':
            rel = c.rows_for(entry)
            if not (len(ref) == len(entry[1]) == 21 and len(rel) == 1):
                raise AssertionError()
            if not ('BlockingSchedule' in c.demangle([rel[0]['symbol']])[0]):
                raise AssertionError()
            if not ((rel[0]['offset'], rel[0]['type'], rel[0]['addend']) == (17, 9, -4)):
                raise AssertionError()
            if not (resolve(va, ref, 17) == 0x64e64c8 and t.rel[0x64e64c8] == 0x5cee190):
                raise AssertionError()
            if not (c.byte_progress.compare(entry[1], ref, rel)['relocation_qualified']):
                raise AssertionError()


def compare(t, target, frame, build, md):
    obj, fn, name, functions, _ = build
    a = frame['start']
    code, body, rel = target.body(a), fn[1], c.rows_for(fn)
    if not (len(code) == len(body) == frame['end'] - a == 832 and len(rel) == 31):
        raise AssertionError()
    stats = c.byte_progress.compare(body, code, rel)
    if not (stats['relocation_qualified'] and stats['equal_non_relocation_bytes'] == 708):
        raise AssertionError()
    counts, bad, constants = c.operand_check(t, obj, fn, a)
    if not (not bad and counts['jump-table'] == 3 and constants == [b'async_wait_inner']):
        raise AssertionError()
    ins = {ip-a for ip, _, _, _ in md.disasm_lite(code, a)}
    dests, labels, helpers, tables = bindings(a), [], {}, {}
    for index, (dest, r, (off, kind, sym, add)) in enumerate(zip(dests, rel, fn[2], strict=True)):
        r.pop('symbol')
        if not (add == TABLES.get(off, 0) - 4):
            raise AssertionError()
        if not (resolve(a, code, off) == dest):
            raise AssertionError()
        key = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        if off in TABLES:
            if not (kind == 2):
                raise AssertionError()
            jumps = []
            for i in range(4):
                k, section, disp = obj.relocs[sym['st_shndx']][add+4+4*i]
                if not (k == 2 and section['st_shndx'] == fn[3]):
                    raise AssertionError()
                offset = dest + struct.unpack('<i', t.read(dest+4*i, 4))[0] - a
                if not (offset in ins and offset == disp-4*i):
                    raise AssertionError()
                jumps.append(hex(offset))
            tables[hex(dest)] = jumps
            label = 'state table ' + str(jumps)
        elif kind == 2:
            if dest == 0x451330:
                if not (t.read(dest, 16) == b'async_wait_inner'):
                    raise AssertionError()
                label = 'async_wait_inner'
            else:
                path, line, col = LOCATIONS[[dests[i] for i in (5, 11, 16, 20)].index(dest)]
                size, l, n = struct.unpack('<QII', t.read(dest+8, 16))
                if not ((l, n) == (line, col)):
                    raise AssertionError()
                if not (t.read(t.rel[dest], size) == f'base/src/{path}.rs'.encode()):
                    raise AssertionError()
                label = f'{path}.rs:{line}:{col}'
        elif kind == 9:
            if dest == 0x64df508:
                if not (target.imports[dest] == key == 'memcpy'):
                    raise AssertionError()
            else:
                if not (t.rel[dest] == GOT[dest] and GOT[dest] in t.fde):
                    raise AssertionError()
            label = c.demangle([key])[0]
        else:
            if not (kind == 4):
                raise AssertionError()
            label = c.demangle([key])[0]
            if dest == 0x63f0a50:
                if not (target.plt_import(dest) == key == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                if not (dest in t.fde):
                    raise AssertionError()
                if not ({6: 'spawn_blocking', 7: 'JoinHandle', 8: '::finish',
                        24: '::blocking<', 25: '::wait_inner::'}[index] in label):
                    raise AssertionError()
                helpers[hex(dest)] = helper(target, functions, key, dest)
        labels.append(label)
        print(hex(a+off), kind, add, hex(dest), label)
    if not (sorted(h['outside'] for h in helpers.values() if 'outside' in h) == [58, 65]):
        raise AssertionError()

    def valid(buf):
        return (len(buf) == len(code) and
                [resolve(a, buf, r['offset']) for r in rel] == dests and
                c.byte_progress.compare(body, buf, rel)['relocation_qualified'])

    if not (valid(code) and not valid(code[:-1]) and not valid(code+b'\0')):
        raise AssertionError()
    if not (not valid(t.read(a+1, len(code)))):
        raise AssertionError()
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        if not (not valid(changed)):
            raise AssertionError()
    for index in (0, 5, 8, 24, 25):
        other = bindings(PEER if a == START else START)[index]
        changed = bytearray(code)
        off = rel[index]['offset']
        struct.pack_into('<i', changed, off, other-a-off-4)
        if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
            raise AssertionError()
        if not (not valid(changed)):
            raise AssertionError()
        print('rejected', hex(a+off), hex(other))
    lsda = unwind(t, frame, obj, fn)
    print(hex(a), hex(frame['fde']), len(code), stats['raw_equal_bytes'], 708, len(rel), len(lsda)//2)
    return dict(start=a, end=frame['end'], offset=0, component='foundation', dependency=None,
                symbol='Shell wait (model) ' + name, body_sha256=digest(body),
                target_body_sha256=digest(code), relocations=rel, destinations=list(map(hex, dests)),
                got={hex(k): hex(v) for k, v in GOT.items()}, names=labels, tables=tables,
                helper_checks=helpers, exception_table=lsda,
                **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (len({d.resolve() for d in args.dirs}) == 3):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print('node115', c.SHA, 'capstone', capstone.__version__)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for caller, site, child in [(0x2cb6500, 0x2cbb490, START), (0x2aeaef0, 0x2aefef6, PEER)]:
        if not ((site, 5, 'call', hex(child)) in md.disasm_lite(target.body(caller), caller)):
            raise AssertionError()
        print(hex(caller), hex(site), 'calls', hex(child))
    cies, frames = eh_frame_records(t.raw)
    selected = {f['start']: f for f in frames if f['start'] in (START, PEER)}
    if not (all(cies[f['cie']]['personality_slot'] == 0x64efa28 for f in selected.values())):
        raise AssertionError()
    builds = [extract(d) for d in args.dirs]
    diagnostics(target)
    for build in builds[:2]:
        task_table(t, target, build)
    rows = [[compare(t, target, selected[a], build, md) for a in (START, PEER)]
            for build in builds[:2]]
    if not (rows[0] == rows[1]):
        raise AssertionError()
    row, peer = rows[0]
    if not (row['destinations'] != peer['destinations'] and row['raw_equal_bytes'] == 711):
        raise AssertionError()
    neg = builds[2][1]
    stats = c.byte_progress.compare(neg[1], target.body(START), c.rows_for(neg))
    print('reversed', digest(neg[1]), len(neg[1]), stats['raw_equal_bytes'],
          stats['equal_non_relocation_bytes'], stats['non_relocation_bytes'])
    if not (not stats['relocation_qualified'] and stats['equal_non_relocation_bytes'] == 678):
        raise AssertionError()
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=832, raw_equal_bytes=711,
               windows=[row], unregistered_comparison=peer)
    for file, blob in [('bodies.bin', builds[0][1][1]), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE/file).write_bytes(blob)
        if not ((HERE/file).read_bytes() == blob):
            raise AssertionError()
        print(file, digest(blob))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
