"""RE-004 #3913. MessagePack UserState and its byte sequence visitor on node #115."""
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
WINDOW_PREFIX = 'node115-fees-user-record-'
RECORD, SEQ = 0x19bdf20, 0x180d5b0
LENGTHS = {RECORD: 8991, SEQ: 1872}
TABLE = 0x502dec
BASES = [0, 900, 972, 1872, 2052, 2124, 2304, 2484]
SLOTS = {0x64e32b0: 0x34696e0, 0x64e32b8: 0x33d1bd0, 0x64dfca8: 0x16815e0,
         0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df848: 0x1681e40, 0x64df4c0: 0x1680cab}
LOCATIONS = {0x642e2b8: (0x4366e1, 64, b'/src/de/value.rs'),
             **{a: (0x43ca47, 61, b'/src/decode.rs') for a in [0x641f9b0, 0x641f9c8, 0x641f9e0, 0x641f9f8]}}
LITERALS = {0x5c95cf: b'F', 0x5c949f: b'T', 0x5c8994: b'l', 0x5c8839: b'm', 0x5c8baf: b'r',
            0x459fd0: b'Date', 0x43351a: b'\x11duplicate field `\xc0\x01`\x00'}
# Discovery bindings by relocation order. Verify all addends, branch tables,
# repeated symbols, data and final code independently on each replay.
BINDINGS = {
    RECORD: [
        0x641ccb0, TABLE, 0x64e32b0, TABLE, 0x641f9b0, 0x17bb950, 0x22a8850, 0x641f9f8,
        0x64df520, 0x641ccb0, 0x22a4ce0, 0x1ae3910, 0x2470760, TABLE, 0x64e32b8, TABLE,
        0x17bb950, TABLE, 0x2852650, 0x64dfca8, TABLE, TABLE, TABLE, TABLE,
        TABLE, TABLE, 0x2856ce0, 0x284baf0, TABLE, TABLE, TABLE, TABLE,
        TABLE, TABLE, TABLE, 0x19ccaf0, 0x1ae3910, 0x64df4a0, 0x18e5980, 0x64df4a0,
        0x2474d20, 0x459fd0, 0x17e3120, 0x1a75ac0, 0x180d5b0, 0x18a1220, 0x2474d20, 0x2848240,
        0x64df508, 0x64df508, 0x64df4a0, 0x641ccb0, 0x64dfca8, 0x283e010, 0x189f500, 0x285c010,
        0x18e5980, 0x283e010, 0x641ccb0, 0x64df4a0, 0x2470760, 0x64df4a0, 0x2474d20, 0x641ccb0,
        0x641ccb0, 0x641ccb0, 0x5c95cf, 0x24a7c50, 0x43351a, 0x18be120, 0x5c949f, 0x24a7c50,
        0x43351a, 0x18be120, 0x5c8994, 0x24a7c50, 0x43351a, 0x18be120, 0x5c8839, 0x24a7c50,
        0x43351a, 0x18be120, 0x5c8baf, 0x24a7c50, 0x43351a, 0x18be120, 0x641f9b0, 0x64df848,
        0x641f9f8, 0x64df848, 0x641f9c8, 0x64df848, 0x641f9b0, 0x64df520, 0x641f9f8, 0x641f9f8,
        0x64df520, 0x641f9c8, 0x64df848, 0x641f9c8, 0x64df520, 0x641f9c8, 0x64df520, 0x641f9e0,
        0x64df848, 0x641f9b0, 0x64df520, 0x187a6e0, 0x18a1220, 0x187a6e0, 0x189f500, 0x18aa210,
        0x64df4c0, 0x189f500, 0x187a6e0, 0x189f500, 0x64df4c0, 0x64df4c0, 0x187ba00, 0x18aa210,
        0x63f0a50, 0x64df4c0,
    ],
    SEQ: [
        0x264b610, 0x2474d20, 0x26501f0, 0x2649020, 0x27265f0, 0x2727bf0, 0x64df4a0, 0x642e2b8,
        0x64df520, 0x642e2b8, 0x64df520, 0x18aa210, 0x63f0a50, 0x64df4c0,
    ],
}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence, data = prefix+'/census.json', prefix+'/bodies.bin'
    windows = []
    for index, (va, r) in enumerate(zip(LENGTHS, records, strict=True)):
        assert (r['start'], r['end']) == (va, va+LENGTHS[va]) and r['result']['relocation_qualified']
        w = dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                 label=('MessagePack any_inner for fee UserState' if va == RECORD else
                        'fee UserState derived byte-sequence visitor'),
                 start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                 source=dict(path=data, encoding='binary', offset=r['source_offset'], length=LENGTHS[va],
                             body_sha256=r['source_body_sha256']),
                 evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
        if va == RECORD:
            w['dependency'] = 'vendored-crates'
        windows.append(w)
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(folder):
    units = [pretty.parse(p.read_bytes()) for p in sorted(folder.glob('fee.libmodel.*.rcgu.o'))]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    chosen = {}
    for key in defs:
        if '12FeeUserState' in key and 'TupleVisitor' not in key:
            if 'any_inner' in key and 'ReadRefReader' in key:
                assert RECORD not in chosen
                chosen[RECORD] = key
            if 'visit_seq' in key and 'SeqDeserializer' in key:
                assert SEQ not in chosen
                chosen[SEQ] = key
    return defs, chosen


def compare(run, fs, tools):
    defs, names = objects(ROOT/'work/fees-user-record'/run)
    read, got, dyn, dynname = tools
    rows, bodies, symbols = [], bytearray(), {}
    for va, n in LENGTHS.items():
        name = names[va]
        u, s = defs[name]
        code = span(u, s)
        raw = read(va, n)
        assert code == u[1][s[2]] and (s[1], s[3], s[4]) == (2, 0, n)
        frame = fs.range_of(va)
        assert frame['start'] == va and frame['end'] == va+n
        cfi = support['frame_check'](u, s[2], name, frame, tools, common['unwind'])
        ops = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw, va))
        starts = {op.address for op in ops}
        assert sum(op.size for op in ops) == n
        fields, branches, linked = [], [], bytearray(code)
        for addr, (o, k, a, ref) in zip(BINDINGS[va], refs(u, s[2]), strict=True):
            assert code[o:o+4] == bytes(4)
            key = ref[0] or u[0][ref[2]]['name']
            assert symbols.setdefault(key, addr) == addr
            assert a == -4 or (addr == TABLE and a+4 in BASES)
            field = dict(offset=o, kind=k, addend=a, width=4, symbol=key, symbol_va=addr)
            if k == 4:
                assert code[o-1] == 0xe8
                if addr == 0x63f0a50:
                    assert key == '_Unwind_Resume'
                else:
                    callee = fs.range_of(addr)
                    assert callee['start'] == addr
                    field['target_size'] = callee['end']-addr
                    resolved = key.removeprefix('.text.')
                    if addr == SEQ:
                        assert resolved == names[SEQ]
                    if resolved in defs:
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
                if addr == TABLE:
                    assert va == RECORD and name in key and buf == bytes(2508)
                    if not branches:
                        for j, typ, extra, entry in refs(v, t[2]):
                            assert (j, typ, entry[2]) == (4*len(branches), 2, s[2])
                            delta = va+extra-TABLE-j
                            assert read(TABLE+j, 4) == struct.pack('<i', delta)
                            branch = TABLE+max(b for b in BASES if b <= j)+delta
                            assert branch in starts
                            branches.append(branch)
                        assert len(branches) == 627
                elif addr == 0x24a7c50:
                    assert 'Display3fmt' in key
                    (p, typ, extra, method), = refs(v, t[2])
                    assert (p, typ, extra) == (15, 9, -4) and 'Formatter3pad' in method[0]
                    assert dyn[0x64df720] == (8, 0, 0x167fa70)
                    assert buf[:p]+struct.pack('<i', 0x64df720+extra-addr-p) == read(addr, 19)
                elif addr in LITERALS:
                    assert buf == read(addr, len(buf)) == LITERALS[addr]
                else:
                    (p, typ, extra, ptr), = refs(v, t[2])
                    assert (p, typ, extra) == (0, 1, 0)
                    text = span(v, ptr)
                    if addr == 0x641ccb0:
                        assert dyn[addr] == (8, 0, 0x5c8728) and read(addr, 24) == buf
                        assert text == read(0x5c8728, 27) == b'failed to fill whole buffer'
                    else:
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
        rows.append(dict(start=va, end=va+n, symbol=name, frame=frame, unwind=cfi, branches=branches,
                         source_offset=len(bodies), source_body_sha256=pretty.sha(code),
                         target_body_sha256=pretty.sha(raw), target_hex=raw.hex(), result=stats, relocations=fields))
        bodies.extend(code)
    return bytes(bodies), rows


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    common['references'](blob, tools, fs)
    bodies, rows = compare('a', fs, tools)
    assert (bodies, rows) == compare('b', fs, tools)
    for r in rows:
        print(hex(r['start']), hex(r['end']), r['result']['raw_equal_bytes'], len(r['relocations']),
              'FDE', hex(r['frame']['fde']), 'LSDA', hex(r['unwind']['lsda_va']), len(r['unwind']['lsda'])//2)


    read, got, dyn, dynname = tools
    control, previous = objects(ROOT/'work/fees-user-pair/a')
    for r, parent, site, shorter in zip(rows, [0x1b6e480, RECORD], [0x1b6e929, 0x19bf420], [8347, 1843], strict=True):
        va = r['start']
        n = LENGTHS[va]
        assert target.callers(img, fs, va) == [parent] and (site, va) in calls(img, fs, parent)
        assert calls(img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in r['relocations'] if f['kind'] == 4]
        old = span(*control[previous[va]])
        assert len(old) == shorter
        r.update(caller=parent, site=site, control_hex=old.hex())
        print('caller', hex(site), 'control', len(old), 'PC32 PLT32 GOTPCREL',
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
        mirror = 0x4b34790 if va == RECORD else 0x47e4d60
        assert hits == [va, mirror]
        twin_calls = calls(img, fs, mirror)
        local_calls = calls(img, fs, va)
        assert len(twin_calls) == len(local_calls)
        changed_count = sum(x != y for (_, x), (_, y) in zip(local_calls, twin_calls))
        assert changed_count > 0
        print('excluded', hex(mirror), 'different direct targets', changed_count, '/', len(local_calls))
        r.update(shapes=hits, excluded_calls=twin_calls)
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
    bad = [TABLE+x for x in BASES+[2504]] + list(LITERALS) + [0x5c8728, 0x24a7c50]
    bad += [r['unwind']['lsda_va'] for r in rows] + [r['frame']['fde']+21 for r in rows]
    moved = [*LOCATIONS, *SLOTS, 0x641ccb0, 0x64df720]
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
    model = (ROOT/'work/fees-user-pair/model.rs').read_bytes()
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha(model), records=rows)
    for filename, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE/filename
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()
