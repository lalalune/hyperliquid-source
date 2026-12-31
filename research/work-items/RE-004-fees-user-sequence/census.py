"""RE-004 #3913. UserState byte-sequence specialization on node #115."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT/'research/work-items'
sys.path.insert(0, str(ITEMS/'RE-004-fees-day-pretty'))
from census import calls, pretty, target

support = runpy.run_path(str(ITEMS/'RE-004-fees-optional-state/support.py'))
common = runpy.run_path(str(ITEMS/'RE-004-fees-user-row/census.py'))
refs, span = support['refs'], support['span']
outer = runpy.run_path(str(ITEMS/'RE-004-fees-user-outer/census.py'))
objects = outer['objects']
WINDOW_PREFIX = 'node115-fees-user-sequence-'
RECORD = 0x2f92520
LENGTHS = {RECORD: 1979}
SLOTS = {k: outer['SLOTS'][k] for k in (
    0x64df4a0, 0x64df520, 0x64df4c0, 0x64dfed0, 0x64df6e8, 0x64df480, 0x64df498)}
LOCATIONS = {0x6473f88: (0x4366e1, 64, b'/src/de/value.rs')}
OPTION = (0x38db660, 0x7a177e, b'option')
MAP = (0x36cce90, 0x79dccb, b'a map or a sequence of tuples')
EXPECTED = {0x646d990: OPTION, 0x646ded0: OPTION, 0x646da10: OPTION, 0x6466240: MAP, 0x6466600: MAP}
# One destination per object relocation in offset order.
BINDINGS = {
    RECORD: [0x380d070, 0x3809ff0, 0x380ad10, 0x3602c70, 0x35ff700,
             0x64df4a0, 0x3905690, 0x6473f88, 0x64df520, 0x6473f88, 0x64df520,
             0x3032870, 0x63f0a50, 0x64df4c0],
    0x3032870: [0x64df4a0, 0x3905690],
}
for handler, table in zip(BINDINGS[RECORD][:5], EXPECTED, strict=True):
    BINDINGS[handler] = [table, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740]
BINDINGS[0x3046740] = [0x64df6e8, 0x64df480, 0x64df508, 0x64df498]


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence, data = prefix+'/census.json', prefix+'/bodies.bin'
    windows = []
    for index, (va, r) in enumerate(zip(LENGTHS, records, strict=True)):
        assert (r['start'], r['end']) == (va, va+LENGTHS[va]) and r['result']['relocation_qualified']
        w = dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                 label='Derived UserState byte-sequence visitor via 0x329f6a0',
                 start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                 source=dict(path=data, encoding='binary', offset=r['source_offset'], length=LENGTHS[va],
                             body_sha256=r['source_body_sha256']),
                 evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
        windows.append(w)
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def compare(run, fs, tools):
    defs, names = objects(ROOT/'work/fees-user-sequence'/run)
    read, got, dyn, dynname = tools
    rows, bodies, symbols = [], bytearray(), {}
    helpers = []
    for va in BINDINGS:
        n = fs.range_of(va)['end']-va
        if va == RECORD:
            assert LENGTHS[va] == n
        name = names[va]
        u, s = defs[name]
        code = span(u, s)
        raw = read(va, n)
        assert code == u[1][s[2]] and (s[1], s[3], s[4]) == (2, 0, n)
        frame = fs.range_of(va)
        assert frame['start'] == va and frame['end'] == va+n
        cfi = support['frame_check'](u, s[2], name, frame, tools, common['unwind'])
        ops = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw, va))
        assert sum(op.size for op in ops) == n
        fields, branches, linked = [], [], bytearray(code)
        for addr, (o, k, a, ref) in zip(BINDINGS[va], refs(u, s[2]), strict=True):
            assert code[o:o+4] == bytes(4)
            key = ref[0] or u[0][ref[2]]['name']
            assert symbols.setdefault(key, addr) == addr
            assert a == -4
            field = dict(offset=o, kind=k, addend=a, width=4, symbol=key, symbol_va=addr)
            if k == 4:
                assert code[o-1] in (0xe8, 0xe9)
                if addr == 0x63f0a50:
                    assert key == '_Unwind_Resume'
                else:
                    callee = fs.range_of(addr)
                    assert callee['start'] == addr
                    field['target_size'] = callee['end']-addr
                    resolved = key.removeprefix('.text.')
                    if addr in BINDINGS:
                        assert names.setdefault(addr, resolved) == resolved
                    if va == RECORD and resolved in defs:
                        v, t = defs[resolved]
                        other = span(v, t)
                        field['object_size'] = len(other)
                        if len(other) == field['target_size']:
                            masks = [dict(offset=p, width=4, kind=ty, addend=extra)
                                     for p, ty, extra, _ in refs(v, t[2])]
                            field['candidate'] = pretty.compare(other, read(addr, len(other)), masks)
            elif k == 9:
                assert got['address'] <= addr < got['address']+got['size']
                if addr == 0x64df508:
                    assert dyn[addr] == (6, 7, 0) and dynname(7) == key == 'memcpy'
                else:
                    assert dyn[addr] == (8, 0, SLOTS[addr])
                    field['relative_target'] = SLOTS[addr]
            else:
                assert k == 2
                v, t = (u, ref) if ref[2] else defs[ref[0]]
                buf = span(v, t)
                if addr in EXPECTED:
                    fn, literal, message = EXPECTED[addr]
                    assert buf == read(addr, 32)
                    (p, typ, extra, method), = refs(v, t[2])
                    assert (p, typ, extra) == (24, 1, 0) and dyn[addr+p] == (8, 0, fn)
                    obj, fmt = (v, method) if method[2] else defs[method[0]]
                    body = span(obj, fmt)
                    (q, ty, a2, string), = refs(obj, fmt[2])
                    assert (q, ty, a2, len(body)) == (14, 2, -4, 25)
                    assert span(obj, string) == read(literal, len(message)) == message, (hex(addr),span(obj,string),message)
                    assert body[:q]+struct.pack('<i', literal+a2-fn-q)+body[q+4:] == read(fn, 25)
                    field.update(expected=fn, literal=literal)
                elif addr in (0x44f07a, 0x452a050):
                    assert len(buf) == (30 if addr == 0x44f07a else 16)
                    assert buf == read(addr, len(buf)) and not list(refs(v, t[2]))
                else:
                    (p, typ, extra, ptr), = refs(v, t[2])
                    assert (p, typ, extra) == (0, 1, 0)
                    text = span(v, ptr)
                    path, length, suffix = LOCATIONS[addr]
                    _, size, line, col = struct.unpack('<QQII', buf)
                    assert text[:size].endswith(suffix) and read(path, length).endswith(suffix)
                    assert dyn[addr] == (8, 0, path)
                    assert read(addr, 24) == struct.pack('<QQII', 0, length, line, col)
                    field.update(line=line, column=col)
            fields.append(field)
            struct.pack_into('<i', linked, o, addr+a-va-o)
        stats = pretty.compare(code, raw, fields)
        assert linked == raw and stats['relocation_qualified']
        record = dict(start=va, end=va+n, symbol=name, frame=frame, unwind=cfi, branches=branches,
                         source_body_sha256=pretty.sha(code),
                         target_body_sha256=pretty.sha(raw), target_hex=raw.hex(), result=stats, relocations=fields)
        if va == RECORD:
            record['source_offset'] = 0
            rows.append(record)
            bodies.extend(code)
        else:
            record['source_hex'] = code.hex()
            helpers.append(record)
    return bytes(bodies), rows, helpers


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    common['references'](blob, tools, fs)
    bodies, rows, helpers = compare('a', fs, tools)
    assert (bodies, rows, helpers) == compare('b', fs, tools)
    for r in rows:
        print(hex(r['start']), hex(r['end']), r['result']['raw_equal_bytes'], len(r['relocations']),
              'FDE', hex(r['frame']['fde']), 'LSDA', hex(r['unwind']['lsda_va']), len(r['unwind']['lsda'])//2)


    read, got, dyn, dynname = tools
    assert len(helpers) == 7
    print('uncredited helpers', len(helpers), sum(r['end']-r['start'] for r in helpers), 'bytes',
          sum(len(r['relocations']) for r in helpers), 'placements')
    for h in helpers:
        va = h['start']
        raw = bytes.fromhex(h['target_hex'])
        src = bytearray.fromhex(h['source_hex'])
        for f in h['relocations']:
            pos = f['offset']
            struct.pack_into('<i', src, pos, f['symbol_va']+f['addend']-va-pos)
        assert src == raw
        for f in h['relocations']:
            pos = f['offset']
            shifted = src.copy()
            struct.pack_into('<i', shifted, pos, f['symbol_va']+f['addend']-va-pos+1)
            assert shifted != raw
        for bit in range(len(src)*8):
            wrong = src.copy()
            wrong[bit//8] ^= 1 << (bit%8)
            assert wrong != raw
        assert read(va-1, len(raw)) != raw and read(va+1, len(raw)) != raw
    print('helper controls', sum((h['end']-h['start'])*8 for h in helpers), 'bits, 31 bindings, 14 extents')
    parent, site = 0x329f6a0, 0x32a0a09
    prior = json.loads((ITEMS/'RE-004-fees-user-record/census.json').read_bytes())
    assert prior['target_sha256'] == target.SHA256
    visitor = prior['records'][1]
    assert visitor['start'] == 0x180d5b0 and visitor['source_body_sha256'] != pretty.sha(bodies)
    defs, names = objects(ROOT/'work/fees-user-outer/a')
    control = span(*defs[names[RECORD]])
    assert control.hex() == visitor['control_hex'] and len(control) == 1843
    print('prior model', len(control), 'different extent from', len(bodies))
    for r in rows:
        va = r['start']
        n = LENGTHS[va]
        assert target.callers(img, fs, va) == [parent] and (site, va) in calls(img, fs, parent)
        assert calls(img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in r['relocations'] if f['kind'] == 4]
        r.update(caller=parent, site=site, control_sha256=pretty.sha(control))
        print('caller', hex(site), 'PC32 PLT32 GOTPCREL',
              *[sum(f['kind'] == k for f in r['relocations']) for k in (2, 4, 9)])
        offset = r['source_offset']
        body = bodies[offset:offset+n]
        masks = {i for f in r['relocations'] for i in range(f['offset'], f['offset']+4)}
        hits = []
        for start, end in zip(fs.starts, fs.starts[1:]):
            if end-start < n or read(start, 32) != body[:32]:
                continue
            if all(i in masks or a == b for i, (a, b) in enumerate(zip(body, read(start, n)))):
                if fs.range_of(start)['end'] == start+n:
                    hits.append(start)
        print('indexed matches', list(map(hex, hits)))
        assert hits == [va]
        r.update(shapes=hits)
        raw = bytes.fromhex(r['target_hex'])
        linked = bytearray(body)
        for f in r['relocations']:
            o = f['offset']
            struct.pack_into('<i', linked, o, f['symbol_va']+f['addend']-va-o)
        assert linked == raw
        for f in r['relocations']:
            changed = linked.copy()
            o = f['offset']
            struct.pack_into('<i', changed, o, f['symbol_va']+f['addend']-va-o+1)
            assert changed != raw
        for bit in range(8*n):
            changed = linked.copy()
            changed[bit//8] ^= 1 << (bit%8)
            assert changed != raw
        assert read(va-1, n) != raw and read(va+1, n) != raw
        print('rejected', 8*n, 'single-bit changes', len(r['relocations']), 'moved bindings and two shifted extents')
    bad = [0x6473f88+16, 0x44f07a, 0x452a050, 0x38db660, 0x7a177e, 0x36cce90, 0x79dccb]
    bad += [r['unwind']['lsda_va'] for r in rows] + [r['frame']['fde']+21 for r in rows]
    moved = [*LOCATIONS, *SLOTS]
    bad += [h['frame']['fde']+12 for h in helpers]
    bad += [h['unwind']['lsda_va'] for h in helpers if 'lsda_va' in h['unwind']]
    moved += [addr+24 for addr in EXPECTED] + [0x64df508]
    for at in bad+moved:
        def changed(addr, size):
            data = bytearray(read(addr, size))
            if addr <= at < addr+size:
                data[at-addr] ^= 1
            return bytes(data)
        changed_dyn = dyn.copy()
        if at in moved:
            k, idx, add = dyn[at]
            changed_dyn[at] = k, idx, add+1
        try:
            compare('a', fs, (changed, got, changed_dyn, dynname))
        except AssertionError:
            continue
        raise ValueError(hex(at))
    print('rejected', len(bad), 'data or unwind and', len(moved), 'dynamic changes')
    model = (ROOT/'work/fees-user-sequence/model.rs').read_bytes()
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha(model), records=rows, helpers=helpers)
    for filename, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE/filename
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()
