"""RE-004 #3913. FeeUserState pair MessagePack reader, static node #115 ELF VAs."""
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

WINDOW_PREFIX = 'node115-fees-user-pair-'
VA, SIZE = 0x1b6e480, 3308
TABLE = 0x584494
DIRECT = {
    '9visit_map': 0x265a4f0, '8HexBytes': 0x1a03ff0, '9any_innerNtNv': 0x19bdf20,
    'SeqDeserializer': 0x18186b0, '20visit_newtype_struct': 0x2641400,
    'drop_in_placeNtC': 0x18a1220, '11visit_bytes': 0x2637bd0,
    'drop_in_placeNtNt': 0x189f500, '9visit_str': 0x26637f0, 'invalid_length': 0x17fbb40,
    'drop_in_placeINt': 0x1882570, '_Unwind_Resume': 0x63f0a50,
}
GOT = {
    'TupleVisitor': (0x64e43b8, 0x3405560),
    'from_utf8': (0x64dfca8, 0x16815e0), 'panic_const_sub_overflow': (0x64df848, 0x1681e40),
    'panic_const_add_overflow': (0x64df520, 0x1681da0), 'panic_in_cleanup': (0x64df4c0, 0x1680cab),
}
def build_delta(records, bodies_sha, census_sha):
    r, = records
    assert r['start'] == VA and r['end'] == VA+SIZE and r['result']['relocation_qualified']
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence, data = prefix + '/census.json', prefix + '/bodies.bin'
    window = dict(id=WINDOW_PREFIX+format(VA, 'x'), target='node115', component='fees',
                  dependency='vendored-crates', label='rmp-serde any_inner FeeUserState pair visitor',
                  start=VA, end=VA+SIZE, target_body_sha256=r['target_body_sha256'],
                  source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                  source=dict(path=data, encoding='binary', offset=0, length=SIZE,
                              body_sha256=r['source_body_sha256']),
                  evidence=evidence, relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={data: bodies_sha, evidence: census_sha})


support = runpy.run_path(str(ITEMS/'RE-004-fees-optional-state/support.py'))
refs, span = support['refs'], support['span']


# Per-caller bindings from the discovery disassembly. The two Expected
# tables are identical except for their placement in distinct linker groups.
VISIT = [0x6435090, 0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120]
BINDINGS = {
    0x3405560: [0x77605c, 0x3819130, 0x383e4e0, 0x38331b0, 0x38731b0, 0x385fe30, 0x3866a70,
                0x3804820, 0x64622f0, 0x37fd6d0, 0x37fd6d0, 0x37d5160, 0x37dc300, 0x38237a0,
                0x3826a00, 0x3804820],
    0x265a4f0: VISIT, 0x2641400: VISIT, 0x2637bd0: VISIT, 0x26637f0: VISIT,
    0x18186b0: [0x641d970, 0x17fbb40, 0x24a5980, 0x641d970, 0x28b7900, 0x64df508, 0x642e2b8, 0x64df520],
    0x18a1220: [0x2474d20, 0x64df4a0, 0x2470760, 0x64df4a0, 0x187ba00, 0x63f0a50, 0x64df4c0],
    0x189f500: [0x4b058c, 0x189e140, 0x64df4a0],
    0x1882570: [0x4ad7d0, 0x189e140, 0x18a1220, 0x64df4a0],
    0x189e140: [0x64df4a0]*4+[0x63f0a50],
}
SLOTS = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64df520: 0x1681da0, 0x64dfed0: 0x5c4f380}


def bind(u, s, dest, masks, tools, fs, defs):
    read, _, dyn, dynname = tools
    code = bytearray(span(u, s))
    branches = []
    for f, addr, (_, kind, add, sym) in zip(masks, BINDINGS[dest], refs(u, s[2]), strict=True):
        pos = f['offset']
        assert code[pos:pos+4] == bytes(4) and add == -4
        if kind == 4:
            if addr != 0x63f0a50:
                assert fs.range_of(addr)['start'] == addr
            else:
                assert sym[0] == '_Unwind_Resume'
        elif kind == 9:
            if addr == 0x64df508:
                assert dyn[addr] == (6, 7, 0) and dynname(7) == sym[0] == 'memcpy'
            else:
                assert dyn[addr] == (8, 0, SLOTS[addr])
                f['relative_target'] = SLOTS[addr]
        else:
            assert kind == 2
            v, t = (u, sym) if sym[2] else defs[sym[0]]
            buf = span(v, t)
            if addr in [0x77605c, 0x4b058c, 0x4ad7d0]:
                assert buf == bytes(132 if addr == 0x77605c else 28)
                cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
                starts = {x.address for x in cs.disasm(bytes(code), dest)}
                for j, ty, a, ref in refs(v, t[2]):
                    assert (j, ty, ref[2]) == (4*len(branches), 2, s[2])
                    branch = dest+a-j
                    assert branch in starts and read(addr+j, 4) == struct.pack('<i', branch-addr)
                    branches.append(branch)
                assert len(branches)*4 == len(buf)
            elif addr in [0x6435090, 0x641d970]:
                (o, typ, a, method), = refs(v, t[2])
                assert (o, typ, a) == (24, 1, 0)
                assert 'TupleVisitor' in method[0] and 'FeeUserState' in method[0]
                assert read(addr, 32) == buf and dyn[addr+24] == (8, 0, 0x26a13d0)
            elif addr in [0x64622f0, 0x642e2b8]:
                (o, typ, a, ptr), = refs(v, t[2])
                assert (o, typ, a) == (0, 1, 0)
                text = span(v, ptr)
                if addr == 0x64622f0:
                    assert text == read(0x7930c4, 27) == b'failed to fill whole buffer'
                    assert read(addr, 24) == buf and dyn[addr] == (8, 0, 0x7930c4)
                else:
                    assert dyn[addr] == (8, 0, 0x4366e1)
                    assert text.rstrip(b'\0').endswith(b'/src/de/value.rs')
                    assert read(0x4366e1, 64).endswith(b'/src/de/value.rs')
                    assert buf[16:] == read(addr+16, 8) == struct.pack('<II', 1096, 17)
            else:
                assert addr in (0x2d49fb0, 0x44f07a)
                assert len(buf) > 0 and buf == read(addr, len(buf))
        f['symbol_va'] = addr
        struct.pack_into('<i', code, pos, addr+add-dest-pos)
    assert code == read(dest, len(code))
    return branches


def compare(run, fs, tools, common):
    read, got, dyn, _ = tools
    parser = support
    refs, span = parser['refs'], parser['span']
    objects = sorted((ROOT/'work/fees-user-pair'/run).glob('fee.libmodel.*.rcgu.o'))
    units = [pretty.parse(o.read_bytes()) for o in objects]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    (unit, sym), = [entry for name, entry in defs.items() if 'FeeUserState' in name and 'TupleVisitor' in name and 'any_inner' in name]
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
        if dest in (0x1882570, 0x18a1220, 0x17fbb40):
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
        extras = {}
        if dest in BINDINGS:
            extras['branches'] = bind(u, s, dest, masks, tools, fs, defs)
            extras['unwind'] = parser['frame_check'](u, s[2], s[0], fr, tools, common['unwind'])
        if dest == 0x1882570:
            edge, = [f for f in masks if f['symbol_va'] == 0x189e140]
            helper(edge['label'], 0x189e140)
        helpers[dest] = dict(**extras, start=dest, symbol=s[0], frame=fr, result=stats, fields=masks,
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
        elif k == 9 and symbol == 'memcpy':
            label, addr = symbol, 0x64df508
            assert dyn[addr] == (6, 7, 0) and tools[3](7) == 'memcpy'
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
            assert k == 2 and span(unit, s) == bytes(972)
            assert add == {0x8c: -4, 0xce: 896}[off]
            if not jumps:
                for j, typ, a, entry in refs(unit, s[2]):
                    assert (j, typ, entry[2]) == (4*len(jumps), 2, i)
                    base = max(x for x in [0, 900] if x <= j)
                    delta = VA+a-TABLE-j
                    assert struct.pack('<i', delta) == read(TABLE+j, 4)
                    branch = TABLE+base+delta
                    assert branch in starts
                    jumps.append(branch)
        else:
            u, obj = (unit, s) if s[2] else defs[s[0]]
            value = span(u, obj)
            if len(value) not in (24, 32):
                raise ValueError(len(value))
            else:
                (o, t, a, ref), = refs(u, obj[2])
                assert (t, a) == (1, 0)
                if len(value) == 32:
                    assert o == 24 and 'Expected' in ref[0]
                    addr, dest, label = 0x641d970, 0x26a13d0, 'Expected'
                    assert fs.range_of(dest)['end'] == dest+25
                    assert value == read(addr, 32)
                    u_fmt, fmt = defs[ref[0]]
                    assert 'TupleVisitor' in ref[0] and 'FeeUserState' in ref[0]
                    code = bytearray(span(u_fmt, fmt))
                    (pos, typ, extra, literal), = refs(u_fmt, fmt[2])
                    assert (pos, typ, extra) == (14, 2, -4)
                    assert span(u_fmt, literal) == read(0x5f3f54, 17) == b'a tuple of size 2'
                    struct.pack_into('<i', code, pos, 0x5f3f54+extra-dest-pos)
                    assert code == read(dest, 25)
                else:
                    assert o == 0
                    text = span(u, ref)
                    if text.startswith(b'failed to fill'):
                        assert text == b'failed to fill whole buffer'
                        addr, dest, label = 0x641ccb0, 0x5c8728, 'short read'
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
    assert placed == raw and len(jumps) == 243 and len(helpers) == 13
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
    assert hits == [VA, 0x31375b0, 0x4aae500]
    print('hits', list(map(hex,hits)))
    assert target.callers(img, fs, VA) == [0x2b4c770]
    assert (0x2b4c8d4, VA) in calls(img, fs, 0x2b4c770)
    r.update(caller=0x2b4c770, site=0x2b4c8d4, excluded=[])
    for other in hits[1:]:
        destinations = calls(img, fs, other)
        assert len(destinations) == len(edges) and destinations[0][1] != edges[0][1]
        r['excluded'].append(dict(start=other, calls=destinations, sha256=pretty.sha(read(other, SIZE))))
        print('excluded', hex(other), 'map', hex(destinations[0][1]))
    for addr in [TABLE, TABLE+900, TABLE+968, 0x641d988, 0x5f3f54, 0x5c8728, 0x44a7ff, 0x64df6c8,
                 r['unwind']['lsda_va'], 0x64e43b8, 0x64df508, 0x641f9b0, 0x641f9c8, 0x641f9f8,
                 0x64350a8, 0x64622f0, 0x4ad7d0, 0x4b058c, 0x77605c, 0x64df4a0, 0x642e2c8]:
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
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((ROOT/'work/fees-user-pair/model.rs').read_bytes()), records=[r])
    for file, content in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content


if __name__ == '__main__':
    main()
