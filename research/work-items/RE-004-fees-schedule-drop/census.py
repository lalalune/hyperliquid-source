"""RE-004 #3913. Static FeeTracker cleanup comparison on Linux x86-64 #115."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = 'node115-fees-schedule-drop-'
SCHEDULE, DEQUE, GUARD, ROW = 0x3f3b5c0, 0x458fc90, 0x45300f0, 0x4535f30
TREE, DATES, SLOT, RESUME, PANIC = 0x3905690, 0x3905a40, 0x64df4a0, 0x63f0a50, 0x64df4c0
BODIES = {
    SCHEDULE: (299, '11FeeSchedule', [SLOT, SLOT, SLOT, TREE, SLOT, RESUME, SLOT, RESUME]),
    DEQUE: (825, '4Drop4dropB1d_', [SLOT, SLOT, DATES, SLOT, SLOT, DATES, ROW, PANIC, ROW, GUARD, RESUME, PANIC, PANIC]),
    GUARD: (340, '7Dropper', [SLOT, SLOT, DATES, ROW, RESUME, PANIC]),
    ROW: (187, 'drop_in_placeTAhj14_', [SLOT, SLOT, DATES]),
}
TWINS = {SCHEDULE: [0x3028a30, 0x3d0c310], ROW: [0x3d5b5c0, 0x3d950f0]}
LABELS = {SCHEDULE: 'FeeSchedule drop in FeeTracker JSON cleanup',
          DEQUE: 'VecDeque drop for FeeTracker referrer rows',
          GUARD: 'VecDeque Dropper for FeeTracker referrer rows'}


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
        if va != SCHEDULE:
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

    def objects(run):
        units = [pretty.parse(p.read_bytes()) for p in
                 sorted((ROOT/'work/fees-schedule-drop65'/run).glob('fee.libmodel.*.rcgu.o'))]
        return {s[0]: (u, s) for u in units for s in u[3] if s[1] == 2 and s[2] and s[4]}

    def unwind(frame, obj, cie, lsda, view):
        # The deque's object FDE has four additional terminal DW_CFA_nop bytes.
        original = obj
        if frame['start'] == DEQUE:
            assert obj[:4] == struct.pack('<I', 84) and obj[-4:] == bytes(4)
            obj = struct.pack('<I', 80)+obj[4:-4]
        data = a['common']['unwind'](frame, obj, cie, lsda, view)
        data.update(object_fde=original.hex(), extra_nops=len(original)-len(obj))
        return data

    def compare(run):
        defs = objects(run)
        names = {}
        for va, (n, needle, _) in BODIES.items():
            names[va], = [k for k in defs if needle in k and ('Referrer' in k or 'FeeSchedule' in k)]
        records, bodies, helpers = [], bytearray(), {}
        for va, (n, _, bindings) in BODIES.items():
            u, s = defs[names[va]]
            frame = fs.range_of(va)
            assert (frame['start'], frame['end']) == (va, va+n)
            code, raw = span(u, s), read(va, n)
            assert s[3:] == (0, n) and len(code) == n
            cfi = a['support']['frame_check'](u, s[2], s[0], frame, tools, unwind)
            fields = []
            for dest, (o, k, add, ref) in zip(bindings, refs(u, s[2]), strict=True):
                key = ref[0] or u[0][ref[2]]['name']
                assert add == -4 and code[o:o+4] == bytes(4)
                if dest in (SLOT, PANIC):
                    assert k == 9 and code[o-2:o] in (b'\xff\x15', b'\xff\x25')
                    assert key == '_rjem_sdallocx' if dest == SLOT else key.endswith('16panic_in_cleanup')
                else:
                    assert k == 4 and code[o-1] == 0xe8
                    if dest in names:
                        assert key.removeprefix('.text.') == names[dest]
                    elif dest == RESUME:
                        assert key == '_Unwind_Resume'
                    else:
                        assert dest in (TREE, DATES)
                        assert ('8IntoIterAhj14_dE10dying_next' if dest == TREE else '13NaiveDateTimeE10dying_next') in key
                        v, t = defs[key]
                        helper = span(v, t)
                        assert fs.range_of(dest)['start'] == dest
                        assert len(helper) == fs.range_of(dest)['end']-dest == 938
                        mask = {i for off, _, _, _ in refs(v, t[2]) for i in range(off, off+4)}
                        gap = sum(i not in mask and x != y for i, (x, y) in enumerate(zip(helper, read(dest, 938))))
                        assert gap == 769
                        helpers[dest] = dict(start=dest, source_hex=helper.hex(), target_hex=read(dest, 938).hex(),
                                             symbol=key, outside_field_differences=gap)
                fields.append(dict(offset=o, kind=k, width=4, addend=add, symbol=key, symbol_va=dest))
            assert a['calls'](img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in fields if f['kind'] == 4]
            stats = a['byte_progress'].compare(code, raw, fields)
            assert place(code, fields, va) == raw and stats['relocation_qualified']
            records.append(dict(start=va, end=va+n, symbol=s[0], frame=frame, unwind=cfi,
                                target_hex=raw.hex(), target_body_sha256=pretty.sha(raw), source_offset=len(bodies),
                                source_body_sha256=pretty.sha(code), result=stats, relocations=fields))
            bodies.extend(code)
        return records, bytes(bodies), list(helpers.values())

    records, bodies, helpers = compare('a')
    assert (records, bodies, helpers) == compare('b')
    defs = objects('a')
    for row in records:
        va, fields, frame = row['start'], row['relocations'], row['frame']
        u, s = defs[row['symbol']]
        code = span(u, s)
        n = len(code)
        raw = read(va, n)
        parents = sorted(target.callers(img, fs, va))
        edges = [(p, site) for p in parents for site, addr in a['calls'](img, fs, p) if addr == va]
        row['callers'] = edges
        assert len(edges) == {SCHEDULE: 8, DEQUE: 19, GUARD: 1, ROW: 4}[va]
        if va == SCHEDULE:
            assert parents == [0x3f3c160, 0x40a2420, 0x40ebcb0]
        if va == DEQUE:
            assert {0x3ccb770, 0x40ebcb0, 0x3f3c160}.issubset(parents)
        mask = {i for f in fields for i in range(f['offset'], f['offset']+4)}
        assert min(mask) >= 16
        shapes = [v for v in fs.starts if read(v, 16) == code[:16] and fs.range_of(v)['end'] == v+n
                  and all(i in mask or x == y for i, (x, y) in enumerate(zip(code, read(v, n))))]
        assert shapes == TWINS.get(va, [])+[va]
        row['excluded_twins'] = [dict(frame=fs.range_of(v), target_hex=read(v, n).hex(),
                                      same_bindings=read(v, n) == place(code, fields, v)) for v in shapes[:-1]]
        print(hex(va), hex(va+n), 'FDE', hex(frame['fde']), 'LSDA', hex(row['unwind'].get('lsda_va', 0)),
              'raw', row['result']['raw_equal_bytes'], 'placed', n, 'fields', len(fields))
        print('call sites', [hex(site) for _, site in edges])
        print('excluded copies', [(hex(x['frame']['start']), x['same_bindings']) for x in row['excluded_twins']])
        bad = [frame['fde']+21]
        if va != ROW:
            bad += [row['unwind']['lsda_va']+2, row['unwind']['cie_va']+23]
        for at in bad:
            def mutated(addr, length):
                buf = bytearray(read(addr, length))
                if addr <= at < addr+length:
                    buf[at-addr] ^= 1
                return bytes(buf)
            try:
                a['support']['frame_check'](u, s[2], s[0], frame, (mutated, *tools[1:]), unwind)
            except AssertionError:
                continue
            raise AssertionError(hex(at))
        for bit in range(n*8):
            changed = bytearray(raw)
            changed[bit//8] ^= 1 << (bit%8)
            assert place(code, fields, va) != changed
        for i, f in enumerate(fields):
            changed = fields.copy()
            changed[i] = dict(f, symbol_va=f['symbol_va']+1)
            assert place(code, changed, va) != raw
        assert read(va+1, n) != raw and read(va-1, n) != raw
        print('rejected', n*8, 'bit changes,', len(fields), 'moved bindings, two shifted starts and', len(bad), 'unwind changes')
    control = objects('control')
    negatives = []
    for va in (SCHEDULE, DEQUE):
        (u, s), = [v for k, v in control.items() if BODIES[va][1] in k and ('Referrer' in k or 'FeeSchedule' in k)]
        negatives.append(span(u, s).hex())
    assert [len(x)//2 for x in negatives] == [291, 2061]
    print('four-CGU control sizes 291 and 2061. Excluded dying_next helpers each differ at 769/938 outside fields')
    aux = records.pop()
    aux['source_hex'] = bodies[aux.pop('source_offset'):].hex()
    doc = dict(target_sha256=target.SHA256, records=records, unregistered_row=aux,
               excluded_helpers=helpers, control_hex=negatives)
    for name, data in [('bodies.bin', bodies[:-BODIES[ROW][0]]), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
