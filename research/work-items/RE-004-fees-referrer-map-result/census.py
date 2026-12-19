"""RE-004 #3913. Referrer map Result cleanup, including IO error ABI and dispatch table."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/'work/fees-referrer-map-result'
WINDOW_PREFIX = 'node115-fees-referrer-map-result-'
RMP, IOM, TABLE = 0x30134a0, 0x3025e80, 0x6575ec
RING, TREE = 0x458fc90, 0x393c690
SLOT, RESUME = 0x64df4a0, 0x63f0a50
SLOTS = {SLOT: ('_rjem_sdallocx', (8, 0, 0x635de30))}
BODIES = {
    RMP: (265, '5L1Map', [TABLE, IOM, RING, SLOT, TREE, SLOT, RESUME]),
    IOM: (209, '3std2io5error5Error', [SLOT]*4+[RESUME]),
    RING: (825, '8VecDeque', []),
    TREE: (1001, '8IntoIter', []),
}
LABELS = {RMP: 'MessagePack Result cleanup for the referrer map'}
PARENTS = {RMP: [0x33c4ad0]}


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

    def compare(run, profile):
        units = [pretty.parse(p.read_bytes()) for p in sorted((WORK/run/profile).glob('fee.libmodel.*rcgu.o'))]
        defs = [(u, s) for u in units for s in u[3] if s[1] == 2 and s[2] and s[4]]

        if profile == 'omitted':
            (u, s), = [(u, s) for u, s in defs if '6Result' in s[0] and '5L1Map' in s[0]
                       and '8Referrer' in s[0] and '9rmp_serde6decode5Error' in s[0]]
            code = span(u, s)
            assert len(code) == 171
            return [], {RMP: dict(symbol=s[0], source_hex=code.hex(), profile=profile)}
        selected = [RMP, IOM]
        names, reverse, rows, helpers = {}, {}, [], {}
        for va in selected:
            n, needle, _ = BODIES[va]
            if va == IOM:
                assert needle in reverse[va]
            else:
                key, = [s[0] for _, s in defs if needle in s[0] and '8Referrer' in s[0] and s[4] == n]
                assert '9rmp_serde6decode5Error' in key and '6Result' in key
                assert reverse.setdefault(va, key) == key
            key = reverse[va]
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
                    assert k == 2 and va == RMP and o == 37 and ref[2] and name.startswith('.rodata.')
                    entries = list(refs(u, ref[2]))
                    assert len(entries) == 7 and u[1][ref[2]] == bytes(28)
                    for i, (off, kind, addend, branch) in enumerate(entries):
                        assert off == 4*i and kind == 2 and branch[2] == s[2]
                        delta = va+addend-TABLE-off
                        assert struct.pack('<i', delta) == read(TABLE+off, 4)
                        assert struct.pack('<i', delta+1) != read(TABLE+off, 4)
                        entry = TABLE+delta
                        assert entry == va+[50, 50, 223, 223, 223, 144, 144][i]
                        literals.append(dict(field=TABLE+off, addend=addend, kind=kind,
                                             destination=entry, data_hex=read(TABLE+off, 4).hex()))
                else:
                    assert k == 4 and code[o-1] == (0xe9 if dest == IOM else 0xe8)
                    if dest == RESUME:
                        assert name == '_Unwind_Resume'
                    else:
                        assert BODIES[dest][1] in name
                fields.append(dict(offset=o, kind=k, width=4, addend=add, symbol=name, symbol_va=dest))
            assert a['calls'](img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in fields if f['kind'] == 4 and f['symbol_va'] != IOM]
            stats = a['byte_progress'].compare(code, raw, fields)
            assert place(code, fields, va) == raw and stats['relocation_qualified'], (hex(va),stats)
            rows.append(dict(start=va, end=va+n, symbol=key, frame=frame, unwind=cfi, profile=profile,
                             callers=callers.get(va), literals=literals, target_hex=raw.hex(),
                             target_body_sha256=pretty.sha(raw), source_hex=code.hex(),
                             source_body_sha256=pretty.sha(code), result=stats, relocations=fields))

        for va, length in [(TREE, 985), (RING, 2061)]:
            (u, s), = [(u, s) for u, s in defs if s[0] == reverse[va]]
            code = span(u, s)
            n = BODIES[va][0]
            assert len(code) == length != n and fs.range_of(va)['end'] == va+n
            helpers[va] = dict(symbol=s[0], source_hex=code.hex(), target_hex=read(va, n).hex(),
                               source_size=length, target_size=n, profile=profile)
        return rows, helpers

    records, excluded, gaps, bodies = [], [], [], bytearray()
    for profile in ['retained', 'omitted']:
        rows, helpers = compare('a', profile)
        assert (rows, helpers) == compare('b', profile)
        for va, r in helpers.items():
            print(profile, 'negative', hex(va), len(bytes.fromhex(r['source_hex'])), 'vs', BODIES[va][0])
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
            r['source_offset'] = len(bodies)
            bodies.extend(code)
            records.append(r)
    assert [r['start'] for r in records] == list(LABELS)
    print('7 PC32 dispatch entries replayed, 7 displaced entries rejected')
    print('credited extents', len(records), 'bits rejected', len(bodies)*8,
          'bindings moved', sum(len(r['relocations']) for r in records))
    doc = dict(target_sha256=target.SHA256, records=records, excluded=excluded, gaps=gaps)
    for name, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
