"""RE-004 #3913. Second MessagePack UserState specialization on node #115."""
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
WINDOW_PREFIX = 'node115-fees-user-outer-'
RECORD, SEQ = 0x329f6a0, 0x2f92520
LENGTHS = {RECORD: 8347}
TABLE = 0x712da8
BASES = [0, 900, 972, 1872, 2052, 2124, 2304, 2484]
SLOTS = {0x64e32b0: 0x34696e0, 0x64e32b8: 0x33d1bd0, 0x64dfca8: 0x16815e0,
         0x64df4a0: 0x635de30, 0x64df520: 0x1681da0, 0x64df848: 0x1681e40, 0x64df4c0: 0x1680cab}
SLOTS.update({
    0x64dfed0: 0x5c4f380,
    0x64dff68: 0x14ba530,
    0x64e3e80: 0x3489ad0,
    0x64e2a40: 0x342a410,
    0x64e26c0: 0x348c240,
    0x64e3a30: 0x346b310,
    0x64e3a38: 0x33ca340,
    0x64e2228: 0x3423120,
    0x64df6e8: 0x141e3a0,
    0x64df480: 0x6355830,
    0x64df498: 0x141e264,
})
LOCATIONS = {a: (0x43ca47, 61, b'/src/decode.rs') for a in [0x6464f60, 0x6464f78, 0x6464f90, 0x6464fa8, 0x6464fc0]}
TABLES = {
    RECORD: (TABLE, 2508, BASES),
    0x31d5e50: (0x6d6eb4, 972, [0, 900]),
    0x3144080: (0x6acd8c, 972, [0, 900]),
    0x31c4390: (0x6d1fbc, 972, [0, 900]),
    0x2f68710: (0x64e328, 1044, [0, 900, 972]),
    0x30673b0: (0x66a718, 2120, [0, 900, 972, 1872, 1948, 2024, 2100]),
}
EXPECTED = {0x6474a58: (0x3c4cf30, 0x454c20, b'field identifier'),
            0x6474eb8: (0x3c4d170, 0x456830, b'struct UserState')}
LITERALS = {0x793170: b's', 0x7932e5: b'b', 0x793679: b't',
            0x793f98: b'F', 0x793e68: b'T', 0x7932e9: b'l', 0x7931d5: b'm', 0x793504: b'r',
            0x459fd0: b'Date', 0x43351a: b'\x11duplicate field `\xc0\x01`\x00'}
# Discovery bindings by relocation order. Verify all addends, branch tables,
# repeated symbols, data and final code independently on each replay.
BINDINGS = {
    RECORD: [
        0x64622f0, 0x712da8, 0x64e32b0, 0x712da8, 0x6464f60, 0x2f3e830, 0x451a350, 0x712da8,
        0x64e32b8, 0x712da8, 0x2f3e830, 0x712da8, 0x3bbe240, 0x64dfca8, 0x712da8, 0x712da8,
        0x712da8, 0x712da8, 0x712da8, 0x712da8, 0x3bc1030, 0x3ba0b20, 0x712da8, 0x712da8,
        0x712da8, 0x712da8, 0x712da8, 0x712da8, 0x712da8, 0x31d5e50, 0x3144080, 0x31c4390,
        0x459fd0, 0x2f68710, 0x30673b0, 0x6464fa8, 0x64df520, 0x64622f0, 0x4519680, 0x2f92520,
        0x3029240, 0x3ba0160, 0x64df508, 0x64df508, 0x64622f0, 0x64dfca8, 0x3b9c820, 0x30273d0,
        0x3144080, 0x392d0b0, 0x31c4390, 0x64df4a0, 0x3bc2850, 0x3b9c820, 0x64622f0, 0x64df4a0,
        0x392cb90, 0x64df4a0, 0x392d0b0, 0x64622f0, 0x64622f0, 0x64622f0, 0x7932e9, 0x46dd7f0,
        0x43351a, 0x3046740, 0x793f98, 0x46dd7f0, 0x43351a, 0x3046740, 0x793504, 0x46dd7f0,
        0x43351a, 0x3046740, 0x793e68, 0x46dd7f0, 0x43351a, 0x3046740, 0x7931d5, 0x46dd7f0,
        0x43351a, 0x3046740, 0x6464f60, 0x64df848, 0x6464fa8, 0x64df848, 0x6464f78, 0x64df848,
        0x6464f60, 0x64df520, 0x6464fa8, 0x6464fa8, 0x64df520, 0x6464f78, 0x64df848, 0x6464f78,
        0x64df520, 0x6464f78, 0x64df520, 0x6464f90, 0x64df848, 0x6464f60, 0x64df520, 0x3002010,
        0x3029240, 0x3002010, 0x30273d0, 0x3032870, 0x64df4c0, 0x30273d0, 0x3002010, 0x30273d0,
        0x64df4c0, 0x64df4c0, 0x30034a0, 0x3032870, 0x63f0a50, 0x64df4c0,
    ],
    0x2f3e830: [
        0x64622f0, 0x32e36c0,
    ],
    0x451a350: [
        0x64622f0, 0x30673b0,
    ],
    0x3bbe240: [
        0x6474a58, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740,
    ],
    0x3bc1030: [
        0x6474a58, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740,
    ],
    0x3ba0b20: [
        0x6474a58, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740,
    ],
    0x31d5e50: [
        0x64622f0, 0x6d6eb4, 0x64dff68, 0x6d6eb4, 0x31d5e50, 0x31d5e50, 0x6464fa8, 0x64df520,
        0x31d5e50, 0x64622f0, 0x64dfca8, 0x64622f0, 0x6464f60, 0x64df848, 0x6464fa8, 0x64df848,
        0x6464f78, 0x64df848, 0x6464f78, 0x64df520,
    ],
    0x3144080: [
        0x6acd8c, 0x64e3e80, 0x6acd8c, 0x3763a30, 0x30034a0, 0x37afd60, 0x64622f0, 0x30034a0,
        0x64622f0, 0x37769a0, 0x6464fa8, 0x64df520, 0x35f2670, 0x64dfca8, 0x35e2c20, 0x30273d0,
        0x36357c0, 0x35e2c20, 0x6464f60, 0x64df848, 0x6464fa8, 0x64df848, 0x6464f78, 0x64df848,
        0x6464f78, 0x64df520, 0x6464fc0, 0x64df848, 0x6464f90, 0x64df848, 0x6464f60, 0x64df520,
        0x3013e80, 0x30034a0, 0x30034a0, 0x3013e80, 0x3013e80, 0x63f0a50, 0x64df4c0,
    ],
    0x31c4390: [
        0x6d1fbc, 0x64e2a40, 0x6d1fbc, 0x372caa0, 0x3032870, 0x379ba10, 0x64622f0, 0x3032870,
        0x64622f0, 0x3790330, 0x6464fa8, 0x64df520, 0x35f1d80, 0x64dfca8, 0x35e83a0, 0x30273d0,
        0x3634680, 0x35e83a0, 0x6464f60, 0x64df848, 0x6464fa8, 0x64df848, 0x6464f78, 0x64df848,
        0x6464f78, 0x64df520, 0x6464fc0, 0x64df848, 0x6464f90, 0x64df848, 0x6464f60, 0x64df520,
        0x300ee00, 0x3032870, 0x3032870, 0x300ee00, 0x300ee00, 0x63f0a50, 0x64df4c0,
    ],
    0x2f68710: [
        0x64622f0, 0x64622f0, 0x64e328, 0x64e26c0, 0x64e328, 0x44181b0, 0x6464fa8, 0x64df520,
        0x441a160, 0x43e7bd0, 0x64622f0, 0x64622f0, 0x64dfca8, 0x44ebbb0, 0x43efb60, 0x64e328,
        0x64622f0, 0x441b430, 0x43e7bd0, 0x30273d0, 0x6464f60, 0x64df848, 0x6464fa8, 0x64df848,
        0x6464f78, 0x64df848, 0x6464f60, 0x64df520, 0x6464f78, 0x64df520, 0x30273d0, 0x30273d0,
        0x30273d0, 0x63f0a50, 0x64df4c0,
    ],
    0x30673b0: [
        0x66a718, 0x64e3a30, 0x66a718, 0x64622f0, 0x66a718, 0x64e3a38, 0x66a718, 0x36a5440,
        0x34a3440, 0x3ba0c70, 0x64dfca8, 0x66a718, 0x66a718, 0x66a718, 0x66a718, 0x66a718,
        0x3bbdc20, 0x66a718, 0x3bbfba0, 0x66a718, 0x66a718, 0x66a718, 0x46a6350, 0x66a718,
        0x66a718, 0x451b950, 0x31d5e50, 0x64e2228, 0x36a5440, 0x64622f0, 0x64622f0, 0x2f95c80,
        0x3b9e300, 0x46a6350, 0x64dfca8, 0x3b9c280, 0x30273d0, 0x3bc2060, 0x451b950, 0x3b9c280,
        0x64622f0, 0x793170, 0x793679, 0x793504, 0x7932e5, 0x46dd7f0, 0x43351a, 0x3046740,
        0x64e2228, 0x6464f60, 0x64df848, 0x6464fa8, 0x64df848, 0x6464f78, 0x64df848, 0x6464fa8,
        0x64df520, 0x6464f78, 0x64df520, 0x6464f90, 0x64df848, 0x6464f60, 0x64df520, 0x6464fa8,
        0x64df520, 0x6464f60, 0x64df520, 0x6464f78, 0x64df520, 0x30273d0, 0x30273d0, 0x30273d0,
        0x30273d0, 0x64df4c0, 0x30273d0, 0x63f0a50, 0x64df4c0,
    ],
    0x4519680: [
        0x64622f0, 0x459fd0, 0x2f68710,
    ],
    0x3ba0160: [
        0x6474eb8, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740,
    ],
    0x3b9c820: [
        0x6474eb8, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740,
    ],
    0x3bc2850: [
        0x6474eb8, 0x64dfed0, 0x452a050, 0x44f07a, 0x3046740,
    ],
    0x3046740: [
        0x64df6e8, 0x64df480, 0x64df508, 0x64df498,
    ],
}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    evidence, data = prefix+'/census.json', prefix+'/bodies.bin'
    windows = []
    for index, (va, r) in enumerate(zip(LENGTHS, records, strict=True)):
        assert (r['start'], r['end']) == (va, va+LENGTHS[va]) and r['result']['relocation_qualified']
        w = dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='fees',
                 label='MessagePack any_inner for fee UserState reached through 0x31375b0',
                 dependency='vendored-crates',
                 start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                 source=dict(path=data, encoding='binary', offset=r['source_offset'], length=LENGTHS[va],
                             body_sha256=r['source_body_sha256']),
                 evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))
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
    defs, names = objects(ROOT/'work/fees-user-outer'/run)
    read, got, dyn, dynname = tools
    rows, bodies, symbols = [], bytearray(), {}
    helpers = []
    for va in BINDINGS:
        table, total, bases = TABLES.get(va, (None, 0, []))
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
        starts = {op.address for op in ops}
        assert sum(op.size for op in ops) == n
        fields, branches, linked = [], [], bytearray(code)
        for addr, (o, k, a, ref) in zip(BINDINGS[va], refs(u, s[2]), strict=True):
            assert code[o:o+4] == bytes(4)
            key = ref[0] or u[0][ref[2]]['name']
            assert symbols.setdefault(key, addr) == addr
            assert a == -4 or (addr == table and a+4 in bases)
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
                    if addr == SEQ:
                        assert resolved == names[SEQ]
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
                if addr == table:
                    assert name in key and buf == bytes(total)
                    if not branches:
                        for j, typ, extra, entry in refs(v, t[2]):
                            assert (j, typ, entry[2]) == (4*len(branches), 2, s[2])
                            delta = va+extra-table-j
                            assert read(table+j, 4) == struct.pack('<i', delta)
                            branch = table+max(b for b in bases if b <= j)+delta
                            assert branch in starts
                            branches.append(branch)
                        assert 4*len(branches) == total
                elif addr == 0x46dd7f0:
                    assert 'Display3fmt' in key
                    (p, typ, extra, method), = refs(v, t[2])
                    assert (p, typ, extra) == (15, 9, -4) and 'Formatter3pad' in method[0]
                    assert dyn[0x64df720] == (8, 0, 0x167fa70)
                    assert buf[:p]+struct.pack('<i', 0x64df720+extra-addr-p) == read(addr, 19)
                elif addr in EXPECTED:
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
                elif addr in LITERALS:
                    assert buf == read(addr, len(buf)) == LITERALS[addr]
                else:
                    (p, typ, extra, ptr), = refs(v, t[2])
                    assert (p, typ, extra) == (0, 1, 0)
                    text = span(v, ptr)
                    if addr == 0x64622f0:
                        assert dyn[addr] == (8, 0, 0x7930c4) and read(addr, 24) == buf
                        assert text == read(0x7930c4, 27) == b'failed to fill whole buffer'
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
    assert len(helpers) == 15
    print('uncredited helpers', len(helpers), sum(r['end']-r['start'] for r in helpers), 'bytes',
          sum(len(r['relocations']) for r in helpers), 'placements',
          sum(len(r['branches']) for r in helpers), 'jump entries')
    # One direct and one option-wrapped reference converge on the same
    # inner reader. Its unlinked bytes already have a representative.
    inner, = [h for h in helpers if h['start'] == 0x30673b0]
    prior = ITEMS/'RE-004-fees-user-state-rmp'
    twin = json.loads((prior/'census.json').read_bytes())
    assert twin['target_sha256'] == target.SHA256
    other, = twin['records']
    assert other['start'] == 0x1a75ac0 and inner['source_hex'] == (prior/'bodies.bin').read_bytes().hex()
    changed_count = 0
    for a, b in zip(other['relocations'], inner['relocations'], strict=True):
        assert all(a[k] == b[k] for k in ('offset', 'kind', 'addend'))
        changed_count += a['symbol_va'] != b['symbol_va']
    assert changed_count == 57
    print('same inner object 0x1a75ac0 and 0x30673b0, changed bindings', changed_count, 'of 77')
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
    print('helper controls', sum((h['end']-h['start'])*8 for h in helpers), 'bits, 251 bindings, 30 extents')
    previous = json.loads((ITEMS/'RE-004-fees-user-record/census.json').read_bytes())
    assert previous['target_sha256'] == target.SHA256
    old, visitor = previous['records']
    assert old['start'] == 0x19bdf20 and old['end']-old['start'] == 8991
    assert old['control_hex'] == bodies.hex() and old['source_body_sha256'] != pretty.sha(bodies)
    assert visitor['start'] == 0x180d5b0
    defs, chosen = objects(ROOT/'work/fees-user-outer/a')
    seq = span(*defs[chosen[SEQ]])
    assert seq.hex() == visitor['control_hex'] and len(seq) == 1843
    assert fs.range_of(SEQ)['end']-SEQ == 1979
    print('excluded byte-sequence', hex(SEQ), '1843 vs 1979')
    parent, site = 0x31375b0, 0x3137a59
    for r in rows:
        va = r['start']
        n = LENGTHS[va]
        assert target.callers(img, fs, va) == [parent] and (site, va) in calls(img, fs, parent)
        assert calls(img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in r['relocations'] if f['kind'] == 4]
        assert (0x329f8d4, 0x451a350) in calls(img, fs, va)
        assert (0x32a03a5, 0x30673b0) in calls(img, fs, va)
        assert (0x32a0a09, SEQ) in calls(img, fs, va)
        nested = calls(img, fs, 0x451a350)
        assert len(nested) == 1 and nested[0][1] == 0x30673b0
        r.update(caller=parent, site=site, nested=nested)
        print('caller', hex(site), 'via option', hex(nested[0][0]), 'PC32 PLT32 GOTPCREL',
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
    bad = [TABLE+x for x in BASES+[2504]] + list(LITERALS) + [0x7930c4, 0x46dd7f0]
    bad += [r['unwind']['lsda_va'] for r in rows] + [r['frame']['fde']+21 for r in rows]
    moved = [*LOCATIONS, *SLOTS, 0x64622f0, 0x64df720]
    bad += [table for table, size, bases in TABLES.values() if table != TABLE]
    bad += [0x44f07a, 0x452a050, 0x454c20, 0x456830, 0x3c4cf30, 0x3c4d170]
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
    model = (ROOT/'work/fees-user-outer/model.rs').read_bytes()
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha(model), records=rows, helpers=helpers)
    for filename, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', bodies)]:
        path = HERE/filename
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        assert path.read_bytes() == data


if __name__ == '__main__':
    main()
