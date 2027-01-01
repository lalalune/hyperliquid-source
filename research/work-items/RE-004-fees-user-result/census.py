"""RE-004 #3913. Fee user map result destructor, dispatch and checked layouts."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/'work/fees-user-result'
WINDOW_PREFIX = 'node115-fees-user-result-'

VA, TABLE, IOM = 0x300fc10, 0x657058, 0x3025e80
BUCKET, VEC = 0x3d95c80, 0x3004b70
SLOT, RESUME, PANIC, ADD = 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x64df520
SLOTS = {
    SLOT: ('_rjem_sdallocx', (8, 0, 0x635de30)),
    PANIC: ('16panic_in_cleanup', (8, 0, 0x1680cab)),
    ADD: ('24panic_const_add_overflow', (8, 0, 0x1681da0)),
}
SITES = {0x647a820: (2489, 9), 0x647a910: (169, 43)}
BODIES = {
    VA: (415, '8IndexMapAhj14_', [TABLE, IOM, SLOT, BUCKET, SLOT, *SITES, ADD,
                                  VEC, PANIC, BUCKET, SLOT, RESUME, PANIC]),
    IOM: (209, '3std2io5error5Error', [SLOT]*4+[RESUME]),
    VEC: (191, '3VecINt', [BUCKET, SLOT, BUCKET, SLOT, RESUME, PANIC]),
}
LABELS = {VA: 'Result drop glue for MessagePack FeeTracker users IndexMap'}
PARENTS = {VA: [0x30809c0]}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    data, evidence = base+'/bodies.bin', base+'/census.json'
    windows = []
    for index, (va, row) in enumerate(zip(LABELS, records, strict=True)):
        assert row['start'] == va and row['end'] == va+BODIES[va][0] and row['result']['relocation_qualified']
        w = dict(id=WINDOW_PREFIX+format(va, 'x'), label=LABELS[va], target='node115', component='fees',
                 start=va, end=row['end'], target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Complete x86-64 FDE and post-ThinLTO STT_FUNC',
                 source=dict(path=data, encoding='binary', offset=row['source_offset'], length=BODIES[va][0],
                             body_sha256=row['source_body_sha256']),
                 evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
        w['dependency'] = 'rust-core'
        windows.append(w)
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def place(code, fields, va):
    linked = bytearray(code)
    for f in fields:
        o = f['offset']
        struct.pack_into('<i', linked, o, f['symbol_va']+f['addend']-va-o)
    return bytes(linked)


def main():
    if not __debug__:
        raise RuntimeError('requires assertions')
    a = runpy.run_path(str(ROOT/'research/work-items/RE-004-fees-user-insertion/census.py'))
    target, pretty, refs, span = (a[k] for k in ('target', 'pretty', 'refs', 'span'))
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    tools = pretty.image_tools(blob)
    read, _, dyn, _ = tools
    assert read(RESUME, 2) == b'\xff\x25'
    slot = RESUME+6+struct.unpack('<i', read(RESUME+2, 4))[0]
    assert slot == 0x64ee178
    with (ROOT/target.BINARY).open('rb') as stream:
        elf = a['ELFFile'](stream)
        plt = elf.get_section_by_name('.rela.plt')
        relocation, = [r for r in plt.iter_relocations() if r['r_offset'] == slot]
        assert relocation['r_info_type'] == 7 and relocation['r_addend'] == 0
        assert elf.get_section(plt['sh_link']).get_symbol(relocation['r_info_sym']).name == '_Unwind_Resume'

    for addr, (_, rel) in SLOTS.items():
        assert dyn[addr] == rel
    callers = {}
    for va, parents in PARENTS.items():
        assert sorted(target.callers(img, fs, va)) == parents
        callers[va] = [(v, site) for v in parents for site, d in a['calls'](img, fs, v) if d == va]
        assert {v for v, site in callers[va]} == set(parents)

    def unwind(frame, obj, cie, lsda, view):
        n = struct.unpack('<I', read(frame['fde'], 4))[0]+4
        original = obj
        if n != len(obj):
            assert len(obj) == n+4 and obj[-4:] == bytes(4), (hex(frame['start']),len(obj),n)
            obj = struct.pack('<I', n-4)+obj[4:n]
        out = a['common']['unwind'](frame, obj, cie, lsda, view)
        out.update(object_fde=original.hex(), extra_nops=len(original)-len(obj))
        return out


    def load(run):
        units = [pretty.parse(p.read_bytes()) for p in sorted((WORK/run).glob('fee.*rcgu.o')) if p.stat().st_size]
        defs = [(u, s) for u in units for s in u[3] if s[1] == 2 and s[2] and s[4]]
        return units, defs

    def root(defs):
        (u, s), = [(u, s) for u, s in defs if '6Result' in s[0] and '12FeeUserState' in s[0]
                   and '9rmp_serde6decode5Error' in s[0] and '8IndexMapAhj14_' in s[0]]
        return u, s

    def compare(run):
        units, defs = load(run)
        names, reverse, rows = {}, {}, []
        for va in BODIES:
            n, needle, _ = BODIES[va]
            if va == VA:
                reverse[va] = root(defs)[1][0]
            key = reverse[va]
            assert needle in key
            (u, s), = [(u, s) for u, s in defs if s[0] == key and s[4] == n]
            code, raw = span(u, s), read(va, n)
            frame = fs.range_of(va)
            assert (frame['start'], frame['end']) == (va, va+n)
            assert s[3:] == (0, n) and len(code) == n
            cfi = a['support']['frame_check'](u, s[2], s[0], frame, tools, unwind)
            fields, literals = [], []
            for dest, (o, k, add, ref) in zip(BODIES[va][2], refs(u, s[2]), strict=True):
                name = (ref[0] or u[0][ref[2]]['name']).removeprefix('.text.')
                assert add == -4 and code[o:o+4] == bytes(4)
                assert names.setdefault(name, dest) == dest and reverse.setdefault(dest, name) == name
                if dest in SLOTS:
                    assert k == 9 and name.endswith(SLOTS[dest][0])
                elif dest == TABLE:
                    assert k == 2 and va == VA and o == 50 and ref[2] and name.startswith('.rodata.')
                    entries = list(refs(u, ref[2]))
                    assert len(entries) == 7 and u[1][ref[2]] == bytes(28)
                    for i, (off, kind, addend, branch) in enumerate(entries):
                        assert off == 4*i and kind == 2 and branch[2] == s[2]
                        delta = va+addend-TABLE-off
                        assert struct.pack('<i', delta) == read(TABLE+off, 4)
                        assert struct.pack('<i', delta+1) != read(TABLE+off, 4)
                        entry = TABLE+delta
                        assert entry == va+[63, 63, 270, 270, 270, 235, 235][i]
                        literals.append(dict(field=TABLE+off, addend=addend, kind=kind,
                                             destination=entry, data_hex=read(TABLE+off, 4).hex()))

                elif dest in SITES:
                    assert k == 2
                    (v, t), = [(v, t) for v in units for t in v[3] if t[0] == name and t[2]]
                    ptr, = list(refs(v, t[2]))
                    assert ptr[:3] == (0, 1, 0)
                    data = span(v, t)
                    assert data == read(dest, 24) == struct.pack('<QQII', 0, 69, *SITES[dest])
                    path = span(v, ptr[3])
                    assert path == read(0x43b901, 69)+b'\0'
                    assert dyn[dest] == (8, 0, 0x43b901)
                    literals.append(dict(site=dest, data_hex=data.hex(), path=path[:-1].decode()))
                else:
                    assert k == 4 and code[o-1] == (0xe9 if dest == IOM else 0xe8)
                    if dest == RESUME:
                        assert name == '_Unwind_Resume'
                    elif dest == BUCKET:
                        assert '8indexmap6Bucket' in name and '12FeeUserState' in name
                    else:
                        assert BODIES[dest][1] in name
                fields.append(dict(offset=o, kind=k, width=4, addend=add, symbol=name, symbol_va=dest))
            assert a['calls'](img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in fields if f['kind'] == 4 and f['symbol_va'] != IOM]
            stats = a['byte_progress'].compare(code, raw, fields)
            assert place(code, fields, va) == raw and stats['relocation_qualified'], (hex(va),stats)
            rows.append(dict(start=va, end=va+n, symbol=key, frame=frame, unwind=cfi, profile="api",
                             callers=callers.get(va), literals=literals, target_hex=raw.hex(),
                             target_body_sha256=pretty.sha(raw), source_hex=code.hex(),
                             source_body_sha256=pretty.sha(code), result=stats, relocations=fields))

        (u, s), = [(u, s) for u, s in defs if s[0] == reverse[BUCKET]]
        code = span(u, s)
        frame = fs.range_of(BUCKET)
        assert frame['start'] == BUCKET and frame['end'] == BUCKET+397 and len(code) == 172
        return rows, dict(symbol=s[0], source_hex=code.hex(), target_hex=read(BUCKET, 397).hex(), frame=frame)

    rows, gap = compare('a')
    assert (rows, gap) == compare('b')
    row = rows[0]
    row['source_offset'] = 0
    for r in rows:
        print(hex(r['start']), hex(r['end']), 'raw', r['result']['raw_equal_bytes'],
              'placed', r['end']-r['start'], 'fields', len(r['relocations']), 'extra CFI nops',
              r['unwind'].get('extra_nops', 0))
    code = bytes.fromhex(row['source_hex'])
    fields = row['relocations']
    va = VA
    mask = {i for f in fields for i in range(f['offset'], f['offset']+4)}
    assert min(mask) >= 16
    shapes = [v for v in fs.starts if read(v, 16) == code[:16] and fs.range_of(v)['end'] == v+len(code)
              and all(i in mask or x == y for i, (x, y) in enumerate(zip(code, read(v, len(code)))))]
    assert shapes == [va], shapes
    raw = read(va, len(code))
    for i, f in enumerate(fields):
        moved = fields.copy()
        moved[i] = dict(f, symbol_va=f['symbol_va']+1)
        assert place(code, moved, va) != raw
    linked = place(code, fields, va)
    for bit in range(8*len(code)):
        changed = bytearray(raw)
        changed[bit//8] ^= 1 << (bit%8)
        assert linked != changed
    assert read(va-1, len(code)) != linked != read(va+1, len(code))
    u, s = root(load('control')[1])
    negative = span(u, s)
    assert len(negative) == 382
    print('7 dispatch words, 2 Locations and path verified, 14 displaced fields and 3320 bit flips rejected')
    print('trade control 382/415 bytes, bucket helper 172/397 bytes, no credit for either')
    doc = dict(target_sha256=target.SHA256, records=[row], excluded=rows[1:], gap=gap,
               control=dict(symbol=s[0], source_hex=negative.hex()))
    for name, data in [('bodies.bin', code), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
