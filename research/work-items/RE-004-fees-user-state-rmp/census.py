"""RE-004 #3913. UserFeeState MessagePack reader, static node #115 ELF VAs."""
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

WINDOW_PREFIX = 'node115-fees-user-state-rmp-'
VA, SIZE = 0x1a75ac0, 7199
TABLE = 0x53c394
DIRECT = {
    'IgnoredAny': 0x19ccaf0, '7ext_len': 0x1c53790,
    'FieldVisitorNtBV_7Visitor20visit_newtype_struct': 0x2848de0, '9visit_map': 0x28535f0,
    'FieldVisitorNtBV_7Visitor9visit_seq': 0x2854a40, '4Boms': 0x27629f0,
    '8FeeTrial': 0x22a3100, '10FeeRateMap': 0x27667a0, 'visit_bytes': 0x2841630,
    '9___VisitorNtBV_7Visitor20visit_newtype_struct': 0x284f140,
    'drop_in_place': 0x189f500, '6custom': 0x18be120, 'visit_str': 0x285a2c0,
    'SeqDeserializer': 0x1810b60, '_Unwind_Resume': 0x63f0a50,
}
GOT = {
    '9___Visitor': (0x64e3a30, 0x346b310), 'FieldVisitor': (0x64e3a38, 0x33ca340),
    'PrimitiveVisitor': (0x64e2228, 0x3423120),
    'from_utf8': (0x64dfca8, 0x16815e0), 'panic_const_sub_overflow': (0x64df848, 0x1681e40),
    'panic_const_add_overflow': (0x64df520, 0x1681da0), 'panic_in_cleanup': (0x64df4c0, 0x1680cab),
}
LITERALS = {b's': 0x5c87d4, b't': 0x5c8d24, b'r': 0x5c8baf, b'b': 0x5c8990,
            b'\x11duplicate field `\xc0\x01`\x00': 0x43351a}


# Symbol order in the post-LTO object and fixed bindings discovered in #115.
FIELD = [0x643ce38, 0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120]
VALUE = [0x643cb38, 0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120]
LINKS = {
    0x346b310: [0x788b88, 0x3ba9ca0, 0x3bb9600, 0x3bb62f0, 0x3bc8b10, 0x3bc4f50, 0x3bc61b0,
                0x3ba7180, 0x64622f0, 0x3ba2c10, 0x3ba2c10, 0x3b96360, 0x3b98d10, 0x3bae940, 0x3bb35d0, 0x3ba7180],
    0x33ca340: [0x76b364, 0x3bac100, 0x3bb06e0, 0x3ba43b0, 0x3bb8a80, 0x3bb1cc0, 0x64622f0,
                0x3b951e0, 0x3b96790, 0x3ba43b0, 0x3bba570],
    0x27667a0: [0x5f70d5, 0x17c4630], 0x1c53790: [0x5c86e0, 0x641ccb0],
    0x2848de0: FIELD, 0x28535f0: FIELD, 0x2854a40: FIELD,
    0x27629f0: [0x459fcc, 0x17ce5a0], 0x22a3100: [0x641ccb0, 0x19f23f0],
    0x19ccaf0: [0x641ccb0, 0x5064dc, 0x64dff68, 0x5064dc, 0x19ccaf0, 0x19ccaf0, 0x641f9f8, 0x64df520,
                0x19ccaf0, 0x641ccb0, 0x64dfca8, 0x641ccb0, 0x641f9b0, 0x64df848, 0x641f9f8, 0x64df848,
                0x641f9c8, 0x64df848, 0x641f9c8, 0x64df520],
    0x3423120: [0x77b6c8, 0x456510, 0x4559c0, 0x450180, 0x64622f0, 0x451210, 0x450170, 0x37dd6e0, 0x37d0510],
    0x1810b60: [0x264a240, 0x2766800, 0x2762970, 0x642e2b8, 0x64df520],
    0x284f140: VALUE, 0x2841630: VALUE, 0x285a2c0: VALUE, 0x189f500: [0x4b058c, 0x189e140, 0x64df4a0],
    0x18be120: [0x64df6e8, 0x64df480, 0x64df508, 0x64df498],
}
SLOTS = {0x64dfed0: 0x5c4f380, 0x64df520: 0x1681da0, 0x64df4a0: 0x635de30, 0x64df480: 0x6355830,
         0x64df498: 0x141e264, 0x64df6e8: 0x141e3a0, 0x64df848: 0x1681e40, 0x64dfca8: 0x16815e0,
         0x64dff68: 0x14ba530}
TABLES = {0x788b88: 132, 0x76b364: 132, 0x77b6c8: 132, 0x5c86e0: 72, 0x5064dc: 972, 0x4b058c: 28}


def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r['start'] == VA and r['end'] == VA+SIZE and r['result']['relocation_qualified']
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence, data = prefix + '/census.json', prefix + '/bodies.bin'
    window = dict(id=WINDOW_PREFIX+format(VA, 'x'), target='node115', component='fees',
                  dependency='vendored-crates', label='rmp-serde any_inner UserFeeState visitor',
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
    objects = sorted((ROOT/'work/fees-user-pair'/run).glob('fee.libmodel.*.rcgu.o'))
    units = [pretty.parse(o.read_bytes()) for o in objects]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    (unit, sym), = [entry for name, entry in defs.items() if 'UserFeeState' in name and 'any_inner' in name]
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
    assert sum(op.size for op in instructions) == SIZE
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
        stats = pretty.compare(code, other, masks) if len(code) == len(other) else None
        assert stats and stats["relocation_qualified"]
        linked = bytearray(code)
        branches = []
        for f, addr, (_, k, add, ref) in zip(masks, LINKS[dest], refs(u, s[2]), strict=True):
            pos = f['offset']
            assert linked[pos:pos+4] == bytes(4)
            if k == 4:
                assert fs.range_of(addr)['start'] == addr
            elif k == 9:
                if addr == 0x64df508:
                    assert dyn[addr] == (6, 7, 0) and tools[3](7) == ref[0] == 'memcpy'
                else:
                    assert dyn[addr] == (8, 0, SLOTS[addr])
                    f['relative_target'] = SLOTS[addr]
            else:
                assert k == 2
                v, t = (u, ref) if ref[2] else defs[ref[0]]
                buf = span(v, t)
                if addr in TABLES:
                    assert buf == bytes(TABLES[addr])
                    if not branches:
                        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
                        boundaries = {ins.address for ins in cs.disasm(code, dest)}
                        for j, typ, a, entry in refs(v, t[2]):
                            assert (j, typ, entry[2]) == (4*len(branches), 2, s[2])
                            rel = dest+a-addr-j
                            assert read(addr+j, 4) == struct.pack('<i', rel)
                            branch = addr+rel+(900 if j >= 900 else 0)
                            assert branch in boundaries
                            branches.append(branch)
                        assert len(branches)*4 == len(buf)
                elif addr in (0x643cb38, 0x643ce38):
                    (o, typ, a, method), = refs(v, t[2])
                    assert (o, typ, a) == (24, 1, 0) and 'Expected' in method[0]
                    assert ('FieldVisitor' in method[0]) == (addr == 0x643ce38)
                    assert buf == read(addr, 32)
                    fmt = 0x292ca50 if addr == 0x643ce38 else 0x292cd90
                    assert dyn[addr+24] == (8, 0, fmt)
                    sub = bytearray(span(v, method))
                    (p, ty, delta, literal), = refs(v, method[2])
                    assert (p, ty, delta) == (14, 2, -4) and len(sub) == 25
                    text = span(v, literal)
                    lit = 0x454c20 if addr == 0x643ce38 else 0x7b9b87
                    assert text == read(lit, len(text)) and text in (b'field identifier', b'struct UserFeeState')
                    struct.pack_into('<i', sub, p, lit+delta-fmt-p)
                    assert sub == read(fmt, 25)
                    f['expected'] = text.decode()
                elif addr in (0x641ccb0, 0x64622f0, 0x641f9b0, 0x641f9c8, 0x641f9f8, 0x642e2b8):
                    (o, typ, a, ptr), = refs(v, t[2])
                    assert (o, typ, a) == (0, 1, 0)
                    text = span(v, ptr)
                    if addr in (0x641ccb0, 0x64622f0):
                        at = 0x5c8728 if addr == 0x641ccb0 else 0x7930c4
                        assert buf == read(addr, 24) and dyn[addr] == (8, 0, at)
                        assert text == read(at, 27) == b'failed to fill whole buffer'
                    else:
                        loc, n, suffix = ((0x4366e1, 64, b'/src/de/value.rs') if addr == 0x642e2b8
                                          else (0x43ca47, 61, b'/src/decode.rs'))
                        assert dyn[addr] == (8, 0, loc) and read(loc, n).endswith(suffix)
                        assert text[:struct.unpack_from("<Q", buf, 8)[0]].endswith(suffix) and buf[16:] == read(addr+16, 8)
                elif dest == 0x3423120:
                    assert buf[:16] == read(addr, 16)
                else:
                    assert buf and buf == read(addr, len(buf))
            f['symbol_va'] = addr
            struct.pack_into('<i', linked, pos, addr+add-dest-pos)
        assert linked == other
        cfi = parser['frame_check'](u, s[2], s[0], fr, tools, common['unwind'])
        helpers[dest] = dict(branches=branches, unwind=cfi, start=dest, symbol=s[0], frame=fr, result=stats, fields=masks,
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
            assert k == 2 and span(unit, s) == bytes(2120)
            assert add in [-4, 896, 968, 1868, 1944, 2020, 2096]
            if not jumps:
                for j, typ, a, entry in refs(unit, s[2]):
                    assert (j, typ, entry[2]) == (4*len(jumps), 2, i)
                    base = max(x for x in [0, 900, 972, 1872, 1948, 2024, 2100] if x <= j)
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
                assert o == 0
                text = span(u, ref)
                if text.startswith(b'failed to fill'):
                    assert text == b'failed to fill whole buffer'
                    addr, dest, label = 0x641ccb0, 0x5c8728, 'short read'
                    assert value == read(addr, len(value)) and text == read(dest, len(text))
                else:
                    _, n, line, col = struct.unpack('<QQII', value)
                    assert text[:n].endswith(b'rmp-serde-1.3.0/src/decode.rs')
                    addr = {621: 0x641f9b0, 569: 0x641f9c8, 588: 0x641f9f8, 574: 0x641f9e0}[line]
                    dest, label = 0x43ca47, 'Location'
                    assert read(dest, 61).endswith(b'rmp-serde/src/decode.rs')
                    assert read(addr, 24) == struct.pack('<QQII', 0, 61, line, col)
                    f.update(line=line, column=col)
                assert dyn[addr+o] == (8, 0, dest)
                f.update(pointer_offset=o, relative_target=dest)
        assert k in (2, 4, 9) and (add == -4 or label == 'dispatch')
        struct.pack_into('<i', placed, off, addr+add-VA-off)
        f.update(label=label, symbol_va=addr)
        fields.append(f)
    assert placed == raw and len(jumps) == 530 and len(helpers) == 17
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
              'unplaced', sum('symbol_va' not in f for f in h['fields']), 'same outside fields', bool(h['result'] and h['result']['relocation_qualified']))
    count = 0
    for h in r['helpers']:
        if not h['result']:
            continue
        linked = bytearray.fromhex(h['source_hex'])
        other = bytes.fromhex(h['target_hex'])
        for f in h['fields']:
            o = f['offset']
            struct.pack_into('<i', linked, o, f['symbol_va']+f['addend']-h['start']-o)
        assert linked == other
        for f in h['fields']:
            changed = linked.copy()
            o = f['offset']
            struct.pack_into('<i', changed, o, f['symbol_va']+1+f['addend']-h['start']-o)
            assert changed != other
            count += 1
    print('rejected helper moves', count)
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
    assert hits == [VA, 0x30673b0, 0x4a06570]
    print('hits', list(map(hex, hits)))
    parents = {0x19bdf20: 0x19bf266, 0x22a8850: 0x22a88f7}
    assert target.callers(img, fs, VA) == sorted(parents)
    for caller, site in parents.items():
        assert (site, VA) in calls(img, fs, caller)
        print('caller', hex(caller), hex(site), '->', hex(VA))
    r.update(callers=parents, excluded=[])
    for other in hits[1:]:
        destinations = calls(img, fs, other)
        assert len(destinations) == len(edges) and destinations[0][1] != edges[0][1]
        r['excluded'].append(dict(start=other, calls=destinations, sha256=pretty.sha(read(other, SIZE))))
        print('excluded', hex(other), 'FeeRateMap', hex(destinations[0][1]))
    for addr in [TABLE+x for x in (0, 900, 972, 1872, 1948, 2024, 2100, 2116)] + [
            *TABLES, 0x643cb50, 0x643ce50, 0x454c20, 0x7b9b87, 0x64dff68, 0x451210, 0x64622f0,
            *LITERALS.values(), 0x5c8728, 0x641f9e0, 0x641f9c8, 0x641f9b0, 0x641f9f8,
            r['unwind']['lsda_va'], 0x64e3a30, 0x64e3a38, 0x64e2228]:
        def changed(start, n):
            buf = bytearray(read(start, n))
            if start <= addr < start+n:
                buf[addr-start] ^= 1
            return bytes(buf)
        altered = dyn.copy()
        if addr in altered:
            kind, sym, value = altered[addr]
            swaps = {0x643cb50: 0x292ca50, 0x643ce50: 0x292cd90}
            altered[addr] = kind, sym, swaps.get(addr, value+8)
        try:
            compare('a', fs, (changed, tools[1], altered, tools[3]), common)
        except AssertionError:
            print('corruption rejected', hex(addr))
        else:
            raise ValueError(hex(addr))
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((ROOT/'work/fees-user-pair/model.rs').read_bytes()), records=[r])
    for file, content in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content


if __name__ == '__main__':
    main()
