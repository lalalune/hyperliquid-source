"""RE-004 #3913. Verify FeeTracker drop glue against the pinned node."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT/'work/fees-tracker-drop'
ITEMS = ROOT/'research/work-items'
VA = 0x3f3c160
LABELS = {VA: 'FeeTracker drop from the JSON state reader'}
WINDOW_PREFIX = 'node115-fees-tracker-drop-'
DEALLOC, PANIC, OVERFLOW, RESUME = 0x64df4a0, 0x64df4c0, 0x64df520, 0x63f0a50
SITES = {0x647a820: (2489, 9), 0x647a910: (169, 43)}
BINDINGS = [
    0x3f3b5c0, 0x39094e0, DEALLOC, 0x3d95c80, DEALLOC, 0x458fc90, DEALLOC, 0x393c690,
    DEALLOC, DEALLOC, 0x3904b80, DEALLOC, 0x3904b80, 0x39350b0, DEALLOC, 0x452d8d0,
    0x452d8d0, DEALLOC, 0x647a820, 0x647a910, OVERFLOW, 0x452d8d0, DEALLOC, RESUME,
    PANIC, DEALLOC, 0x3935f50, 0x3f1f030, PANIC, 0x3d95c80, DEALLOC, PANIC,
    0x3f45760, 0x3f1ced0, 0x3f45210, 0x3f3e9d0, RESUME, PANIC,
]
# Alternative destinations of calls at +11, +52d, +599, +5a5, +5b1 and +5c0.
ALTERNATES = {
    0x3029470: [0x3028a30, 0x3004b70, 0x3032f10, 0x3002c80, 0x30329c0, 0x302bd20],
    0x3d0cbb0: [0x3d0c310, 0x3cef9d0, 0x3d15ee0, 0x3cee610, 0x3d15ae0, 0x3d0f490],
}
DIRECT = {
    0x3f3b5c0: '11FeeSchedule', 0x39094e0: 'SetValZST', 0x3d95c80: '6Bucket',
    0x458fc90: '8VecDeque', 0x393c690: '8IntoIterAhj14_', 0x3904b80: '6StringAhj14_E10dying_next',
    0x39350b0: '5L1Mapyy', 0x452d8d0: 'drop_in_placeSTAhj14_', 0x3935f50: 'SetValZST',
    0x3f1f030: '3VecINt', 0x3f45760: '8IndexMap', 0x3f1ced0: '8Referrer',
    0x3f45210: '6StringAhj14_', 0x3f3e9d0: '5L1MapAhj14_IBH_yy',
}
AUX = {0x3f3b5c0, 0x3935f50, 0x3f1f030, 0x3f45760, 0x3f1ced0, 0x3f45210, 0x3f3e9d0}


def build_delta(records, bodies_sha, census_sha):
    row, = records
    assert row['start'] == VA and row['end'] == VA+1491 and row['result']['relocation_qualified']
    base = HERE.relative_to(ROOT).as_posix()
    data, evidence = base+'/bodies.bin', base+'/census.json'
    assert bodies_sha == row['source_body_sha256']
    w = dict(id=WINDOW_PREFIX+format(VA, 'x'), label=LABELS[VA], target='node115', component='fees',
             start=VA, end=row['end'], target_body_sha256=row['target_body_sha256'],
             source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Complete x86-64 FDE and post-ThinLTO STT_FUNC',
             source=dict(path=data, encoding='binary', offset=0, length=1491, body_sha256=bodies_sha),
             evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[w], evidence_sha256={data: bodies_sha, evidence: census_sha})


def main():
    if not __debug__:
        raise RuntimeError('requires assertions')
    a = runpy.run_path(str(ITEMS/'RE-004-fees-user-insertion/census.py'))
    place = runpy.run_path(str(ITEMS/'RE-004-fees-schedule-drop/census.py'))['place']
    target, pretty, refs, span = (a[k] for k in ('target', 'pretty', 'refs', 'span'))
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    tools = pretty.image_tools(blob)
    read, _, dyn, _ = tools
    frame = fs.range_of(VA)
    assert (frame['start'], frame['end']) == (VA, VA+1491)
    raw = read(VA, 1491)
    assert dyn[DEALLOC] == (8, 0, 0x635de30) and dyn[PANIC] == (8, 0, 0x1680cab)
    assert dyn[OVERFLOW] == (8, 0, 0x1681da0)
    assert read(RESUME, 6) == b'\xff\x25'+struct.pack('<i', 0x64ee178-RESUME-6)
    parents = sorted(target.callers(img, fs, VA))
    assert parents == [0x3f44450, 0x40ebcb0, 0x4112920]
    edges = [(v, site) for v in parents for site, dest in a['calls'](img, fs, v) if dest == VA]
    assert len(edges) == 9 and (0x40ebcb0, 0x40ee249) in edges
    print('callers', [(hex(v), hex(site)) for v, site in edges])

    def objects(run):
        units = [pretty.parse(p.read_bytes()) for p in sorted((WORK/run).glob('fee.libmodel.*.rcgu.o'))]
        defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
        key, = [k for k in defs if 'drop_in_place' in k and '10FeeTracker' in k]
        return defs, defs[key]

    def check(run, view=tools):
        defs, (u, s) = objects(run)
        code = span(u, s)
        assert s[1] == 2 and s[3:] == (0, 1491) and len(code) == 1491
        cfi = a['support']['frame_check'](u, s[2], s[0], frame, view, a['common']['unwind'])
        fields, symbols, names, locations = [], {}, {}, []
        for dest, (o, k, add, t) in zip(BINDINGS, refs(u, s[2]), strict=True):
            key = (t[0] or u[0][t[2]]['name']).removeprefix('.text.')
            assert add == -4 and code[o:o+4] == bytes(4)
            assert symbols.setdefault(key, dest) == dest and names.setdefault(dest, key) == key
            if k == 4:
                assert code[o-1] in (0xe8, 0xe9)
                if dest == RESUME:
                    assert key == '_Unwind_Resume'
                else:
                    assert DIRECT[dest] in key and fs.range_of(dest)['start'] == dest, (hex(dest), key)
            elif k == 9:
                assert {DEALLOC: '_rjem_sdallocx', PANIC: '16panic_in_cleanup',
                        OVERFLOW: 'panic_const_add_overflow'}[dest] in key
            else:
                assert k == 2 and dest in SITES
                v, t = defs[key]
                ptr, = list(refs(v, t[2]))
                assert ptr[:3] == (0, 1, 0)
                buf = span(v, t)
                _, count, line, column = struct.unpack('<QQII', buf)
                assert (line, column) == SITES[dest]
                path = span(v, ptr[3])[:count]
                suffix = b'hashbrown-0.15.2/src/raw/mod.rs'
                assert path.endswith(suffix) and read(0x43b901, 69).endswith(suffix)
                assert dyn[dest] == (8, 0, 0x43b901)
                assert read(dest, 24) == struct.pack('<QQII', 0, 69, line, column)
                locations.append(dict(address=dest, line=line, column=column, source_length=count,
                                      target_length=69, suffix=suffix.decode()))
            fields.append(dict(offset=o, kind=k, addend=add, width=4, symbol=key, symbol_va=dest))
        assert a['calls'](img, fs, VA) == [(VA+f['offset']-1, f['symbol_va']) for f in fields
                                          if f['kind'] == 4 and code[f['offset']-1] == 0xe8]
        stats = a['byte_progress'].compare(code, raw, fields)
        assert place(code, fields, VA) == raw and stats['relocation_qualified']
        helpers = []
        for addr in DIRECT:
            v, t = defs[names[addr]]
            body = span(v, t)
            n = fs.range_of(addr)['end']-addr
            detail = dict(start=addr, symbol=names[addr], target_size=n, source_size=len(body))
            if len(body) == n:
                other = read(addr, n)
                masks = {i for off, _, _, _ in refs(v, t[2]) for i in range(off, off+4)}
                gap = sum(x != y and i not in masks for i, (x,y) in enumerate(zip(body, other)))
                detail['outside_field_differences'] = gap
                assert (gap == 0) == (addr in AUX)
                if not gap:
                    bindings = []
                    for off, kind, add, sym in refs(v, t[2]):
                        key = (sym[0] or v[0][sym[2]]['name']).removeprefix('.text.')
                        dest = 0x3905690 if '8IntoIterAhj14_dE10dying_next' in key else symbols[key]
                        assert kind in (2, 4, 9) and add == -4
                        bindings.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=key, symbol_va=dest))
                    assert place(body, bindings, addr) == other
                    detail.update(source_hex=body.hex(), target_hex=other.hex(), fields=bindings)
            helpers.append(detail)
        assert {r['start'] for r in helpers if 'fields' in r} == AUX
        row = dict(start=VA, end=VA+1491, symbol=s[0], frame=frame, callers=edges, unwind=cfi,
                   target_hex=raw.hex(), target_body_sha256=pretty.sha(raw), source_offset=0,
                   source_body_sha256=pretty.sha(code), result=stats, relocations=fields, locations=locations)
        return code, row, helpers

    code, row, helpers = check('a')
    assert (code, row, helpers) == check('b')
    fields = row['relocations']
    print(hex(VA), hex(VA+1491), 'FDE', hex(frame['fde']), 'LSDA', hex(row['unwind']['lsda_va']),
          'raw', row['result']['raw_equal_bytes'], 'placed', len(code), 'fields', len(fields))
    for r in helpers:
        print(hex(r['start']), r['source_size'], r['target_size'],
              'outside', r.get('outside_field_differences', '-'), 'placed fields', len(r.get('fields', [])))
    mask = {i for f in fields for i in range(f['offset'], f['offset']+4)}
    assert min(mask) >= 16
    shapes = [v for v in fs.starts if read(v, 16) == code[:16] and fs.range_of(v)['end'] == v+len(code)
              and all(i in mask or x == y for i, (x, y) in enumerate(zip(code, read(v, len(code)))))]
    assert shapes == [*ALTERNATES, VA]
    twins = []
    for v, dests in ALTERNATES.items():
        swaps = dict(zip([0x12, 0x52e, 0x59a, 0x5a6, 0x5b2, 0x5c1], dests, strict=True))
        other = [dict(f, symbol_va=swaps.get(f['offset'], f['symbol_va'])) for f in fields]
        assert place(code, fields, v) != read(v, 1491) == place(code, other, v)
        twins.append(dict(frame=fs.range_of(v), differences=swaps, target_hex=read(v, 1491).hex()))
        print('excluded', hex(v), 'changed targets', list(map(hex, dests)))
    for i, f in enumerate(fields):
        changed = fields.copy()
        changed[i] = dict(f, symbol_va=f['symbol_va']+1)
        assert place(code, changed, VA) != raw
    for bit in range(8*len(code)):
        changed = bytearray(raw)
        changed[bit//8] ^= 1 << (bit%8)
        assert place(code, fields, VA) != changed
    assert read(VA+1, len(code)) != raw and read(VA-1, len(code)) != raw
    for at in (frame['fde']+21, row['unwind']['lsda_va']+2, row['unwind']['cie_va']+23):
        def mutated(addr, length):
            buf = bytearray(read(addr, length))
            if addr <= at < addr+length:
                buf[at-addr] ^= 1
            return bytes(buf)
        try:
            check('a', (mutated, *tools[1:]))
        except AssertionError:
            continue
        raise AssertionError(hex(at))
    control = span(*objects('control')[1])
    assert len(control) == 1185
    print('rejected', len(code)*8, 'bit changes,', len(fields), 'moved bindings, two shifted starts, three unwind changes, 1185-byte control')
    doc = dict(target_sha256=target.SHA256, records=[row], excluded_helpers=helpers,
               excluded_twins=twins, control_hex=control.hex())
    for name, data in [('bodies.bin', code), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
