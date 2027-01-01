"""RE-004 #3913. Referrer row B-tree bulk construction and cleanup on #115."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/'work/fees-referrer-bulk'
WINDOW_PREFIX = 'node115-fees-referrer-bulk-'
BULK, NEXT, GUARD, VEC, INTO = 0x3576110, 0x364e8b0, 0x34a7a00, 0x3d82030, 0x3d62850
DATES, SLOT, RESUME, PANIC = 0x3905a40, 0x64df4a0, 0x63f0a50, 0x64df4c0
REF, ROW1, ROW2 = 0x34ac670, 0x3d950f0, 0x3d5b5c0
COPY, MOVE, FAIL, ALLOC = 0x64df508, 0x64df568, 0x64df730, 0x64df490
SLOTS = {
    COPY: ('memcpy', (6, 7, 0)), MOVE: ('memmove', (6, 8, 0)),
    SLOT: ('_rjem_sdallocx', (8, 0, 0x635de30)), PANIC: ('16panic_in_cleanup', (8, 0, 0x1680cab)),
    FAIL: ('5panic', (8, 0, 0x1680e60)), ALLOC: ('18handle_alloc_error', (8, 0, 0x141e251)),
    0x64df480: ('_rjem_malloc', (8, 0, 0x6355830)), 0x64df830: ('13unwrap_failed', (8, 0, 0x1680c10)),
}
BODIES = {
    BULK: (2763, '9bulk_push', [
        COPY, 0x64df480, NEXT, INTO, SLOT, SLOT, ALLOC, DATES, MOVE, MOVE, COPY, MOVE, COPY,
        0x797cfc, 0x6465038, FAIL, ALLOC, 0x4585c0, 0x64650b0, FAIL, 0x797ed4, 0x64651a0,
        FAIL, ALLOC, 0x64650c8, 0x64df830, REF, PANIC, SLOT, REF, PANIC, REF, GUARD, RESUME, PANIC]),
    NEXT: (859, '8Iterator4next', [SLOT, SLOT, DATES]),
    GUARD: (256, '17dedup_sorted_iter', [INTO, SLOT, SLOT, DATES, REF, RESUME, PANIC]),
    VEC: (433, '3VecTAhj14_', [SLOT, SLOT, DATES, SLOT, ROW1, SLOT, RESUME, PANIC]),
    INTO: (448, '4Drop4dropB15_', [SLOT, SLOT, DATES, SLOT, ROW2, SLOT, RESUME, PANIC]),
    DATES: (938, '13NaiveDateTimeE10dying_next', [SLOT, SLOT, SLOT, SLOT, 0x646ebc0,
                                                 0x64df830, 0x646ec38, 0x64df830]),
    REF: (187, 'drop_in_placeNt', [SLOT, SLOT, DATES]),
    ROW1: (187, 'drop_in_placeTAhj14_', [SLOT, SLOT, DATES]),
    ROW2: (187, 'drop_in_placeTAhj14_', [SLOT, SLOT, DATES]),
}
LABELS = {
    BULK: 'BTreeMap bulk_push for FeeTracker referrer rows',
    NEXT: 'DedupSortedIter next for sorted FeeTracker referrer rows',
    GUARD: 'DedupSortedIter cleanup for FeeTracker referrer rows',
    VEC: 'Vec cleanup for FeeTracker referrer rows',
    INTO: 'Vec IntoIter drop for FeeTracker referrer rows',
}
PARENTS = {
    BULK: [0x387feb0, 0x38854b0], NEXT: [BULK], GUARD: [BULK],
    VEC: [0x3d78cc0, 0x3dacee0, 0x3dda9c0], INTO: [GUARD, BULK, 0x3d78cc0],
}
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
        w['dependency'] = 'rust-core' if ('drop_in_place' in row['symbol'] and (row['symbol'].startswith('_ZN4core3ptr') or '_4core3ptr13drop_in_place' in row['symbol'][:64])) else 'rust-alloc'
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
    assert dyn[SLOT] == (8, 0, 0x635de30) and dyn[PANIC] == (8, 0, 0x1680cab)
    assert read(RESUME, 2) == b'\xff\x25'
    slot = RESUME+6+struct.unpack('<i', read(RESUME+2, 4))[0]
    assert slot == 0x64ee178
    with (ROOT/target.BINARY).open('rb') as stream:
        elf = a['ELFFile'](stream)
        plt = elf.get_section_by_name('.rela.plt')
        relocation, = [r for r in plt.iter_relocations() if r['r_offset'] == slot]
        assert relocation['r_info_type'] == 7 and relocation['r_addend'] == 0
        assert elf.get_section(plt['sh_link']).get_symbol(relocation['r_info_sym']).name == '_Unwind_Resume'

        symbols = elf.get_section_by_name('.dynsym')
        for addr in (COPY, MOVE):
            assert symbols.get_symbol(dyn[addr][1]).name == SLOTS[addr][0]
    for addr, (_, rel) in SLOTS.items():
        assert dyn[addr] == rel
    for parent, dest in [(0x3c193d0, 0x3ccb770), (0x3ccb770, 0x387feb0),
                         (0x3cbbd10, 0x38854b0)]:
        assert dest in [d for site, d in a['calls'](img, fs, parent)]
    callers = {}
    for va, parents in PARENTS.items():
        assert sorted(target.callers(img, fs, va)) == parents
        callers[va] = [(v, site) for v in parents for site, d in a['calls'](img, fs, v) if d == va]
        assert {v for v, site in callers[va]} == set(parents)

    def unwind(frame, obj, cie, lsda, view):
        original = obj
        if frame['start'] == GUARD:
            assert len(obj) == 80 and obj[-4:] == bytes(4)
            obj = struct.pack('<I', 72)+obj[4:-4]
        result = a['common']['unwind'](frame, obj, cie, lsda, view)
        result.update(object_fde=original.hex(), extra_nops=len(original)-len(obj))
        return result

    def next_frame(u, s, frame):
        eh = u[2]['.eh_frame']
        pc, = [o for o, k, ad, t in refs(u, eh) if k == 2 and not ad and t[2] == s[2]]
        data = u[1][eh]
        obj = data[pc-8:pc+72]
        assert obj[:4] == struct.pack('<I', 76) and obj[-4:] == bytes(4)
        f = frame['fde']
        linked = read(f, 76)
        assert linked[:4] == struct.pack('<I', 72) and obj[12:-4] == linked[12:]
        assert struct.unpack_from('<i', linked, 8)[0]+f+8 == NEXT
        off = pc-4-struct.unpack_from('<I', obj, 4)[0]
        cie = data[off:off+24]
        assert cie[:4] == struct.pack('<I', 20) and cie[9:12] == b'zR\0'
        assert cie == read(f+4-struct.unpack_from('<I', linked, 4)[0], len(cie))
        return dict(object_fde=obj.hex(), target_fde=linked.hex(), cie=cie.hex(), extra_nops=4)

    def compare(run, profile):
        units = [pretty.parse(p.read_bytes()) for p in sorted((WORK/run/profile).glob('fee.libmodel.*rcgu.o'))]
        defs = [(u, s) for u in units for s in u[3] if s[1] == 2 and s[2] and s[4]]
        selected = [BULK, NEXT, GUARD, VEC, REF, ROW1] if profile == 'bulk' else [INTO, ROW2, DATES]
        names, reverse, rows, helpers = {}, {}, [], {}
        for va in selected:
            n, needle, _ = BODIES[va]
            if va in (REF, ROW1, ROW2, DATES):
                assert needle in reverse[va]
            else:
                key, = [s[0] for _, s in defs if needle in s[0] and '8Referrer' in s[0] and s[4] == n]
                assert reverse.setdefault(va, key) == key
            key = reverse[va]
            (u, s), = [(u, s) for u, s in defs if s[0] == key and s[4] == n]
            code, raw = span(u, s), read(va, n)
            frame = fs.range_of(va)
            assert (frame['start'], frame['end']) == (va, va+n)
            assert s[3:] == (0, n) and len(code) == n
            cfi = None
            if va in LABELS:
                cfi = (next_frame(u, s, frame) if va == NEXT else
                       a['support']['frame_check'](u, s[2], s[0], frame, tools, unwind))
            fields, literals = [], []
            for dest, (o, k, add, ref) in zip(BODIES[va][2], refs(u, s[2]), strict=True):
                name = (ref[0] or u[0][ref[2]]['name']).removeprefix('.text.')
                assert add == -4 and code[o:o+4] == bytes(4)
                assert names.setdefault(name, dest) == dest and reverse.setdefault(dest, name) == name
                if dest in SLOTS:
                    assert k == 9 and name.endswith(SLOTS[dest][0])
                elif k == 2:
                    data = span(u, ref)
                    assert data == read(dest, len(data))
                    if dest >= 0x6400000:
                        ptr_va = 0x43a956 if va == DATES else 0x4344f8
                        assert dyn[dest] == (8, 0, ptr_va)
                        ptr, = list(refs(u, ref[2]))
                        assert ptr[:3] == (0, 1, 0)
                        path = span(u, ptr[3])
                        count = struct.unpack_from('<Q', data, 8)[0]
                        assert path == read(ptr_va, count)+b'\0'
                        assert path.endswith(b'/btree/navigate.rs\0' if va == DATES else b'/btree/node.rs\0')
                    else:
                        assert data.startswith(b'assertion failed: ')
                    literals.append(dict(va=dest, data_hex=data.hex()))
                else:
                    assert k == 4 and code[o-1] == 0xe8
                    if dest == RESUME:
                        assert name == '_Unwind_Resume'
                    elif dest == DATES:
                        assert '13NaiveDateTimeE10dying_next' in name
                    else:
                        assert BODIES[dest][1] in name
                fields.append(dict(offset=o, kind=k, width=4, addend=add, symbol=name, symbol_va=dest))
            assert a['calls'](img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in fields if f['kind'] == 4]
            stats = a['byte_progress'].compare(code, raw, fields)
            assert place(code, fields, va) == raw and stats['relocation_qualified']
            rows.append(dict(start=va, end=va+n, symbol=key, frame=frame, unwind=cfi, profile=profile,
                             callers=callers.get(va), literals=literals, target_hex=raw.hex(),
                             target_body_sha256=pretty.sha(raw), source_hex=code.hex(),
                             source_body_sha256=pretty.sha(code), result=stats, relocations=fields))
        for va in ([DATES, INTO] if profile == 'bulk' else [NEXT]):
            if va == NEXT:
                key, = [s[0] for _, s in defs if '8Iterator4next' in s[0] and '15DedupSortedIter' in s[0] and '8Referrer' in s[0]]
            else:
                key = reverse[va]
            (u, s), = [(u, s) for u, s in defs if s[0] == key]
            code = span(u, s)
            raw = read(va, fs.range_of(va)['end']-va)
            mask = {i for o, _, _, _ in refs(u, s[2]) for i in range(o, o+4)}
            gap = sum(x != y and i not in mask for i, (x, y) in enumerate(zip(code, raw)))
            assert len(code) != len(raw) or gap
            helpers[va] = dict(symbol=key, profile=profile, source_hex=code.hex(), target_hex=raw.hex(),
                               outside_field_prefix_differences=gap)
        return rows, helpers

    records, excluded, gaps, bodies = [], [], [], bytearray()
    for profile in ['bulk', 'cleanup']:
        rows, helpers = compare('a', profile)
        assert (rows, helpers) == compare('b', profile)
        for va, r in helpers.items():
            print(profile, 'gap', hex(va), len(r['source_hex'])//2, len(r['target_hex'])//2,
                  r['outside_field_prefix_differences'])
        gaps.append(helpers)
        for r in rows:
            va = r['start']
            code = bytes.fromhex(r['source_hex'])
            fields = r['relocations']
            print(profile, hex(va), hex(r['end']), 'raw', r['result']['raw_equal_bytes'],
                  'placed', len(code), 'fields', len(fields))
            if va not in LABELS:
                excluded.append(r)
                continue
            mask = {i for f in fields for i in range(f['offset'], f['offset']+4)}
            assert min(mask) >= 16
            shapes = [v for v in fs.starts if read(v, 16) == code[:16] and fs.range_of(v)['end'] == v+len(code)
                      and all(i in mask or x == y for i, (x, y) in enumerate(zip(code, read(v, len(code)))))]
            assert shapes == [va]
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
            r['source_offset'] = len(bodies)
            bodies.extend(code)
            records.append(r)
    assert [r['start'] for r in records] == list(LABELS)
    print('unique extents', len(records), 'bits rejected', len(bodies)*8,
          'bindings moved', sum(len(r['relocations']) for r in records))
    doc = dict(target_sha256=target.SHA256, records=records, excluded=excluded, gaps=gaps)
    for name, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
