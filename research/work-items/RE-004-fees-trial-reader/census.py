"""RE-004 #3913. FeeTrial MessagePack reader, static node #115 ELF VAs."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
sys.path.insert(0, str(ITEMS / 'RE-004-fees-day-pretty'))
from census import calls, pretty, target

WINDOW_PREFIX = 'node115-fees-trial-reader-'
VA, SIZE = 0x19f23f0, 5212
TABLE = 0x51259c
DIRECT = {
    'IgnoredAny': 0x19ccaf0, '15FeeRateMapSerde': 0x17c4630, '7ext_len': 0x1c53790,
    'FieldVisitorNtBQ_7Visitor20visit_newtype_struct': 0x284e1c0, 'MapAccess': 0x28502f0, 'SeqAccess': 0x2856180,
    '4Date': 0x17e3120, '10FeeRateMap': 0x27667a0, 'visit_bytes': 0x283df90,
    '9___VisitorNtBQ_7Visitor20visit_newtype_struct': 0x284d0e0,
    'invalid_length': 0x17fbb40, 'drop_in_place': 0x189f500, '6custom': 0x18be120,
    'visit_str': 0x285bb50, 'SeqDeserializer': 0x180cbf0, '_Unwind_Resume': 0x63f0a50,
}
GOT = {
    '9___Visitor': (0x64e34b0, 0x342c8a0), 'FieldVisitor': (0x64e34b8, 0x345e880),
    'from_utf8': (0x64dfca8, 0x16815e0), 'panic_const_sub_overflow': (0x64df848, 0x1681e40),
    'panic_const_add_overflow': (0x64df520, 0x1681da0), 'panic_in_cleanup': (0x64df4c0, 0x1680cab),
}
LITERALS = {b'FeeRateMapSerde': 0x5f70d5, b'Date': 0x459fd0, b'e': 0x5c8d25,
            b'n': 0x5c8992, b'b': 0x5c8990, b'\x0fmissing field `\xc0\x01`\x00': 0x4325c4,
            b'\x11duplicate field `\xc0\x01`\x00': 0x43351a}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r['start'] == VA and r['end'] == VA+SIZE and r['result']['relocation_qualified']
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence, data = prefix + '/census.json', prefix + '/bodies.bin'
    window = dict(id=WINDOW_PREFIX+format(VA, 'x'), target='node115', component='fees',
                  dependency='vendored-crates', label='rmp-serde any_inner FeeTrial visitor',
                  start=VA, end=VA+SIZE, target_body_sha256=r['target_body_sha256'],
                  source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                  source=dict(path=data, encoding='binary', offset=0, length=SIZE,
                              body_sha256=r['source_body_sha256']),
                  evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={data: bodies_sha, evidence: census_sha})


def compare(run, fs, tools, common):
    read, got, dyn, _ = tools
    parser = runpy.run_path(str(ITEMS/'RE-004-fees-optional-state/support.py'))
    refs, span = parser['refs'], parser['span']
    objects = sorted((ROOT/'work/fees-trial-reader'/run).glob('fee.libmodel.*.rcgu.o'))
    units = [pretty.parse(o.read_bytes()) for o in objects]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    (unit, sym), = [entry for name, entry in defs.items() if 'FeeTrial' in name and 'any_inner' in name]
    name, kind, i, pos, size = sym
    assert (kind, pos, size) == (2, 0, SIZE) and 'ReadRefReaderSh' in name
    body = span(unit, sym)
    assert body == unit[1][i]
    raw = read(VA, SIZE)
    frame = fs.range_of(VA)
    assert frame['start'] == VA and frame['end'] == VA+SIZE
    unwind = parser['frame_check'](unit, i, name, frame, tools, common['unwind'])
    instructions = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw, VA))
    starts = {op.address for op in instructions}
    assert len(starts) == 1127 and sum(op.size for op in instructions) == SIZE
    fields, jumps, helpers = [], [], {}
    placed = bytearray(body)

    def helper(label, dest):
        if dest in helpers or dest == 0x63f0a50:
            return
        fr = fs.range_of(dest)
        assert fr['start'] == dest
        u, s = defs[label[label.index('_R'):]]
        code = span(u, s)
        assert s[1] == 2 and code == u[1][s[2]]
        other = read(dest, fr['end']-dest)
        masks = [dict(offset=o, kind=k, addend=a, width=4, label=t[0] or u[0][t[2]]['name'])
                 for o, k, a, t in refs(u, s[2])]
        stats = pretty.compare(code, other, masks)
        assert stats['relocation_qualified']
        if dest == 0x17fbb40:
            assert len(code) == 93 and len(masks) == 4
            assert dyn[0x64df6c8] == (8, 0, 0x1689420)
            fmt = b'\x0finvalid length \xc0\x0b, expected \xc0\x00'
            assert span(u, list(refs(u, s[2]))[2][3]) == read(0x44a7ff, len(fmt)) == fmt
            expected = [(36, 9, 'Display', 0x64df6c8), (58, 2, 'Expected', 0x2d49fb0),
                        (70, 2, 'anon', 0x44a7ff), (80, 4, '6custom', 0x18be120)]
            linked = bytearray(code)
            for f, (off, kind, marker, location) in zip(masks, expected, strict=True):
                assert (f['offset'], f['kind'], f['addend']) == (off, kind, -4)
                assert marker in f['label'] and linked[off:off+4] == bytes(4)
                struct.pack_into('<i', linked, off, location-dest-off-4)
                f['symbol_va'] = location
            assert linked == other
        helpers[dest] = dict(start=dest, symbol=s[0], frame=fr, result=stats, fields=masks,
                             source_hex=code.hex(), target_hex=other.hex())

    for off, k, add, s in refs(unit, i):
        symbol = s[0] or unit[0][s[2]]['name']
        f = dict(offset=off, kind=k, width=4, addend=add, symbol=symbol)
        assert body[off:off+4] == bytes(4)
        if k == 4:
            opts = [t for t in DIRECT if t in symbol]
            assert len(opts) == 1, (symbol, opts)
            label, = opts
            addr = DIRECT[label]
            helper(symbol, addr)
        elif k == 9:
            label, = [t for t in GOT if t in symbol]
            addr, dest = GOT[label]
            assert got['address'] <= addr < got['address']+got['size']
            assert dyn[addr] == (8, 0, dest)
            f['relative_target'] = dest
            if 'Visitor' in label:
                assert 'any_num' in symbol
                helper(symbol, dest)
        elif 'any_inner' in symbol:
            label, addr = 'dispatch', TABLE
            assert k == 2 and span(unit, s) == bytes(1888)
            assert add == {0x89: -4, 0xc7: 896, 0x20a: 968}.get(off, 1868)
            if not jumps:
                for j, typ, a, entry in refs(unit, s[2]):
                    assert (j, typ, entry[2]) == (4*len(jumps), 2, i)
                    base = max(x for x in [0, 900, 972, 1872] if x <= j)
                    delta = VA+a-TABLE-j
                    assert struct.pack('<i', delta) == read(TABLE+j, 4)
                    branch = TABLE+base+delta
                    assert branch in starts
                    jumps.append(branch)
        elif 'Display3fmt' in symbol:
            label, addr = 'Display', 0x24a7c50
            assert fs.range_of(addr)['start'] == addr
        else:
            u, obj = (unit, s) if s[2] else defs[s[0]]
            value = span(u, obj)
            if value in LITERALS:
                addr, label = LITERALS[value], 'literal'
                assert read(addr, len(value)) == value
                f['literal'] = value.hex()
            else:
                (o, t, a, ref), = refs(u, obj[2])
                assert (t, a) == (1, 0)
                if len(value) == 32:
                    assert o == 24 and 'Expected' in ref[0]
                    addr, dest, label = 0x641ce90, 0x5c4f180, 'Expected'
                    assert fs.range_of(dest)['end'] == dest+23
                    assert value == read(addr, 32)
                else:
                    assert o == 0
                    text = span(u, ref)
                    if text.startswith(b'failed to fill'):
                        assert text == b'failed to fill whole buffer'
                        addr, dest, label = 0x641ccb0, 0x5c8728, 'short read'
                    elif text.startswith(b'struct FeeTrial'):
                        assert text == b'struct FeeTrial with 3 elements'
                        addr, dest, label = 0x641d290, 0x5c9597, 'sequence length'
                    else:
                        _, n, line, col = struct.unpack('<QQII', value)
                        assert text[:n].endswith(b'rmp-serde-1.3.0/src/decode.rs')
                        addr = {621: 0x641f9b0, 569: 0x641f9c8, 588: 0x641f9f8}[line]
                        dest, label = 0x43ca47, 'Location'
                        assert read(dest, 61).endswith(b'rmp-serde/src/decode.rs')
                        assert read(addr, 24) == struct.pack('<QQII', 0, 61, line, col)
                        f.update(line=line, column=col)
                    if label != 'Location':
                        assert value == read(addr, len(value)) and text == read(dest, len(text))
                assert dyn[addr+o] == (8, 0, dest)
                f.update(pointer_offset=o, relative_target=dest)
        assert k in (2, 4, 9) and (add == -4 or label == 'dispatch')
        struct.pack_into('<i', placed, off, addr+add-VA-off)
        f.update(label=label, symbol_va=addr)
        fields.append(f)
    assert placed == raw and len(jumps) == 472 and len(helpers) == 17
    assert set(DIRECT) == {f['label'] for f in fields if f['kind'] == 4}
    result = pretty.compare(body, raw, fields)
    assert result['relocation_qualified']
    return body, dict(start=VA, end=VA+SIZE, frame=frame, symbol=name, source_offset=0,
                      target_hex=raw.hex(), target_body_sha256=pretty.sha(raw), source_body_sha256=pretty.sha(body),
                      relocations=fields, result=result, jumps=jumps, helpers=list(helpers.values()), unwind=unwind)


def main():
    if not __debug__:
        raise RuntimeError('replay requires assertions')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    tools = pretty.image_tools(blob)
    read, _, dyn, _ = tools
    common = runpy.run_path(str(ITEMS/'RE-004-fees-user-row/census.py'))
    common['references'](blob, tools, fs)
    body, r = compare('a', fs, tools, common)
    assert (body, r) == compare('b', fs, tools, common)
    fields = r['relocations']
    raw = read(VA, SIZE)
    edges = [(VA+f['offset']-1, f['symbol_va']) for f in fields if f['kind'] == 4]
    assert calls(img, fs, VA) == edges
    print('two builds', hex(VA), hex(VA+SIZE), 'FDE', hex(r['frame']['fde']),
          'LSDA', hex(r['unwind']['lsda_va']), len(bytes.fromhex(r['unwind']['lsda'])))
    print('raw', r['result']['raw_equal_bytes'], '/', SIZE, 'placed', SIZE)
    print('PC32 PLT32 GOTPCREL', *[sum(f['kind'] == k for f in fields) for k in [2, 4, 9]])
    print('dispatch', hex(TABLE), len(r['jumps']), 'distinct targets', len(set(r['jumps'])))
    for h in r['helpers']:
        print('helper', hex(h['start']), len(h['source_hex'])//2, len(h['target_hex'])//2,
              'unplaced', sum('symbol_va' not in f for f in h['fields']), 'same outside fields', h['result'] is not None)
    placed = bytearray(body)
    for f in fields:
        o, a, dest = f['offset'], f['addend'], f['symbol_va']
        struct.pack_into('<i', placed, o, dest+a-VA-o)
        print(hex(o), f['label'], hex(dest), a)
    assert placed == raw
    for f in fields:
        bad = placed.copy()
        off = f['offset']
        struct.pack_into('<i', bad, off, f['symbol_va']+8+f['addend']-VA-off)
        assert bad != raw
    for bit in range(SIZE*8):
        bad = placed.copy()
        bad[bit//8] ^= 1 << (bit%8)
        assert bad != raw
    assert placed != read(VA-1, SIZE) and placed != read(VA+1, SIZE)
    print('rejected', len(fields), 'moved bindings,', SIZE*8, 'bit flips, two extent shifts')
    masks = {o for f in fields for o in range(f['offset'], f['offset']+4)}
    hits = []
    for a, b in zip(fs.starts, fs.starts[1:]):
        if b-a < SIZE or read(a, 32) != body[:32]:
            continue
        candidate = read(a, SIZE)
        if all(i in masks or p == q for i, (p, q) in enumerate(zip(candidate, body))):
            if fs.range_of(a)['end'] == a+SIZE:
                hits.append(a)
    assert hits == [VA, 0x31d8560, 0x48c18d0]
    for v, caller in zip(hits, [0x22a3100, 0x451b950, 0x4d44870], strict=True):
        assert target.callers(img, fs, v) == [caller]
        assert calls(img, fs, caller) == [(caller+0xb6, v)]
        print('caller', hex(caller+0xb6), '->', hex(v))
    r.update(caller=0x22a3100, site=0x22a31b6, excluded=[])
    for other in hits[1:]:
        destinations = calls(img, fs, other)
        assert len(destinations) == len(edges) and destinations[0][1] != edges[0][1]
        r['excluded'].append(dict(start=other, calls=destinations, sha256=pretty.sha(read(other, SIZE))))
        print('excluded', hex(other), 'IgnoredAny', hex(destinations[0][1]))
    for addr in [TABLE, TABLE+900, TABLE+972, TABLE+1872, TABLE+1884,
                 0x5f70d5, 0x459fd0, 0x5c9597, 0x5c8728, 0x44a7ff, 0x64df6c8, r['unwind']['lsda_va'], 0x64e34b0, 0x64e34b8]:
        def changed(start, n):
            buf = bytearray(read(start, n))
            if start <= addr < start+n:
                buf[addr-start] ^= 1
            return bytes(buf)
        altered = dyn.copy()
        if addr in altered:
            kind, sym, value = altered[addr]
            altered[addr] = kind, sym, value+8
        try:
            compare('a', fs, (changed, tools[1], altered, tools[3]), common)
        except AssertionError:
            print('corruption rejected', hex(addr))
        else:
            raise ValueError(hex(addr))
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'model.rs').read_bytes()), records=[r])
    for file, content in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content


if __name__ == '__main__':
    main()
