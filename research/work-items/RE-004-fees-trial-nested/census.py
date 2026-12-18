"""RE-004 #3913. Link FeeTrial's nested Date and four-rate readers, node 115."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TRIAL = HERE.parent/'RE-004-fees-trial-reader'
base = runpy.run_path(str(TRIAL/'numbers.py'))
pretty, target = base['pretty'], base['target']
refs, span = base['refs'], base['span']
row = runpy.run_path(str(HERE.parent/'RE-004-fees-user-row/census.py'))

# Discovery VAs. Select by Rust symbol, type and caller context at replay.
RATE, DATE = 0x17c4630, 0x17e3120
ARRAY, VALUE, DAY = 0x344c690, 0x3423120, 0x348c240
TAGS = ('ArrayVisitorAdj4_', 'PrimitiveVisitor', 'NaiveDateVisitor')
JUMPS = {RATE: 0x49e228, DATE: 0x4a5118, ARRAY: 0x783050, VALUE: 0x77b6c8, DAY: 0x78ec98}
METHODS = {
    ARRAY: dict(f32=0x3811f70, i64=0x383f0d0, i32=0x38314a0, u64=0x3874990,
                u16=0x3860f20, u32=0x3867f00, u8=0x3804fb0, i8=0x3801ed0,
                bool=0x37d6150, unit=0x37e2c00, f64=0x3823b90, i16=0x3828ec0),
    VALUE: dict(unit=0x37dd6e0, bool=0x37d0510),
    DAY: dict(f32=0x43fa790, i64=0x4413d00, i32=0x440c430, u64=0x44265b0,
              u16=0x441f7d0, u32=0x4421e00, u8=0x43f8cf0, i8=0x43f4ee0,
              bool=0x43e1520, unit=0x43e66d0, f64=0x4400c40, i16=0x4406960),
}
DIRECT = {
    RATE: dict(map=0x2655240, seq=0x17fb170, newtype_struct=0x2643600,
               bytes=0x26350d0, str=0x265d560),
    DATE: dict(map=0x2b8c2c0, seqQ=0x2b8dfa0, seqI=0x2b8d670, bytes=0x2b883d0,
               str=0x2ce1990, newtype_struct=0x2b89e50),
}
TABLES = ((0x6434650, 0x6434050, 0x644be98), (0x646ca90, 0x646b230, 0x6489d80))
FORMAT = ((0x26a1700, 0x26a17a0, 0x2c7cc60), (0x38db9a0, 0x38db900, 0x44dc4d0))
TEXT = ((0x5f3ca7, 0x945180, 0x46c97f), (0x79ebad, 0x945180, 0x46c97f))
EXPECTED = (b'an array of length 4', b'f64', b'a formatted date string')
SLOTS = dict(base['reader']['GOT'], Unexpected=(0x64dfed0, 0x5c4f380),
             to_naive_date=(0x64e1b48, 0x1627430))
SLOTS.update(zip(TAGS, [(0x64e25f0, ARRAY), (0x64e2228, VALUE), (0x64e26c0, DAY)]))
CONSTANTS = {0: 0x451210, 16: 0x450170, 32: 0x456510, 48: 0x4559c0, 64: 0x450180}
LOCATIONS = {569: 0x641f9c8, 588: 0x641f9f8, 621: 0x641f9b0, 1096: 0x642e2b8}


def objects(path):
    units = [pretty.parse(p.read_bytes()) for p in sorted(path.glob('fee.*.rcgu.o'))
             if p.name.startswith(('fee.libmodel.', 'fee.serde_core-', 'fee.chrono-'))]
    return {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}


def tag(name):
    index, = [i for i, t in enumerate(TAGS) if t in name]
    return index


def date_items(u, s, read, dyn):
    value = span(u, s)
    assert len(value) == 192
    fields = list(refs(u, s[2]))
    assert [o for o, _, _, _ in fields] == [56, 128]
    for o, kind, a, ref in fields:
        assert kind == 1 and not a and span(u, ref) == read(0x46c5e8, 1) == b'-'
        assert dyn[0x6405480+o] == (8, 0, 0x46c5e8)
    return value


def compare(defs, tools, fs, parent):
    read, got, dyn, _ = tools
    pending, rows, tables, literals = {}, {}, {}, {}
    for va, token in [(RATE, '15FeeRateMapSerde'), (DATE, '4Date')]:
        h, = [h for h in parent['helpers'] if h['start'] == va]
        name, = [n for n in defs if token in n and 'deserialize_newtype_struct' in n and 'ReadRefReader' in n]
        assert span(*defs[name]).hex() == h['source_hex']
        pending[va] = (name, False)

    def follow(va, name, numeric):
        pair = name.removeprefix('.text.'), numeric
        if va in rows:
            assert rows[va]['symbol'] == pair[0]
        else:
            assert pending.setdefault(va, pair) == pair
        return va

    def call(va, key, numeric):
        if 'visit_' in key:
            if va == RATE and 'PrimitiveVisitor' in key:
                assert 'visit_bytes' in key
                dest = 0x2633960
            else:
                choices = METHODS[va] if va in METHODS else DIRECT[va]
                dest, = [v for m, v in choices.items() if 'visit_'+m in key]
            return follow(dest, key, va in METHODS)
        calls = {'drop_in_place': 0x189f500, 'invalid_length': 0x17fbb40,
                 '_Unwind_Resume': 0x63f0a50, 'parse_internal': 0x1620be0,
                 '6custom': 0x18bdf30 if va == 0x2ce1990 else (0x3046740 if numeric else 0x18be120)}
        dest, = [v for k, v in calls.items() if k in key]
        if dest != 0x63f0a50:
            assert fs.range_of(dest)['start'] == dest
        return dest

    def data(va, name, numeric, u, s, key):
        v, obj = (u, s) if s[2] else defs[key]
        value = span(v, obj)
        if key.startswith('.LCPI'):
            if va == RATE:
                dest = 0x4590f8
                assert value == struct.pack('<II', 3, 37)
            else:
                assert va == VALUE
                dest = CONSTANTS[obj[3]]
                value = value[:16]
        elif va in FORMAT[numeric]:
            t = tag(name)
            assert value == EXPECTED[t]
            dest = TEXT[numeric][t]
        elif len(value) == 192:
            assert va == 0x2ce1990 and value == date_items(v, obj, read, dyn)
            dest = 0x6405480
        elif len(value) == 30:
            assert value == b'\x0einvalid type: \xc0\x0b, expected \xc0\x00'
            dest = 0x44f07a
        else:
            (o, kind, a, ref), = refs(v, obj[2])
            assert (kind, a) == (1, 0)
            if len(value) == 32:
                assert o == 24 and '8Expected3fmt' in ref[0]
                t = tag(ref[0])
                if va in (RATE, 0x17fb170):
                    assert t == 0
                    dest = 0x641ce68
                else:
                    assert t == tag(name)
                    dest = TABLES[numeric][t]
                target_va = follow(FORMAT[numeric][t], ref[0], numeric)
                tables[dest] = target_va
            else:
                assert o == 0 and len(value) == 24
                path = span(v, ref) if ref[2] else span(*defs[ref[0]])
                if path.startswith(b'failed to fill'):
                    dest, target_va = (0x64622f0, 0x7930c4) if va in METHODS else (0x641ccb0, 0x5c8728)
                    assert path == read(target_va, 27) == b'failed to fill whole buffer'
                else:
                    _, n, line, col = struct.unpack('<QQII', value)
                    dest = LOCATIONS[line]
                    if line == 1096:
                        target_va, length = 0x4366e1, 64
                        suffix, original = b'serde_core-1.0.229/src/de/value.rs', b'serde_core/src/de/value.rs'
                    else:
                        target_va, length = 0x43ca47, 61
                        suffix, original = b'rmp-serde-1.3.0/src/decode.rs', b'rmp-serde/src/decode.rs'
                    assert path[:n].endswith(suffix) and read(target_va, length).endswith(original)
                    assert read(dest, 24) == struct.pack('<QQII', 0, length, line, col)
                    assert dyn[dest] == (8, 0, target_va)
                    return dest
            assert dyn[dest+o] == (8, 0, target_va)
        assert value == read(dest, len(value)), hex(dest)
        literals[dest] = value.hex()
        return dest

    while pending:
        va, (name, numeric) = pending.popitem()
        u, s = defs[name]
        source = span(u, s)
        frame = fs.range_of(va)
        assert frame['start'] == va and frame['end'] == va+len(source)
        assert s[1] == 2 and source == u[1][s[2]]
        raw = read(va, len(source))
        unwind = base['support']['frame_check'](u, s[2], name, frame, tools, row['unwind'])
        placed, fields, branches = bytearray(source), [], []
        for off, kind, add, ref in refs(u, s[2]):
            key = ref[0] or u[0][ref[2]]['name']
            assert source[off:off+4] == bytes(4)
            f = dict(offset=off, kind=kind, width=4, addend=add, symbol=key)
            if kind == 4:
                dest = call(va, key, numeric)
            elif kind == 9:
                (dest, addr), = [v for k, v in SLOTS.items() if k in key]
                assert got['address'] <= dest < got['address']+got['size']
                assert dyn[dest] == (8, 0, addr) and fs.range_of(addr)['start'] == addr
                if addr in METHODS:
                    assert 'any_num' in key
                    follow(addr, key, True)
                f['relative_target'] = addr
            elif '7Display3fmt' in key:
                dest = 0x452a050 if numeric else 0x2d49fb0
                assert '8Expected' in key and span(*defs[key]) == read(dest, 16)
            elif va in JUMPS and ref[2] and name in key:
                dest = JUMPS[va]
                size = 132 if va in METHODS else 1044
                assert span(u, ref) == bytes(size)
                if not branches:
                    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
                    starts = {ins.address for ins in cs.disasm(raw, va)}
                    for j, typ, a, label in refs(u, ref[2]):
                        assert (j, typ, label[2]) == (4*len(branches), 2, s[2])
                        delta = va+a-dest-j
                        assert read(dest+j, 4) == struct.pack('<i', delta)
                        branch = dest+max(b for b in (0, 900, 972) if b <= j)+delta
                        assert branch in starts
                        branches.append(branch)
                    assert 4*len(branches) == size
            else:
                dest = data(va, name, numeric, u, ref, key)
            assert kind in (2, 4, 9)
            assert add == -4 or (va in (RATE, DATE) and dest == JUMPS[va] and add in (896, 968)) or (
                va == 0x2ce1990 and dest == 0x6405480 and add == 188)
            f['symbol_va'] = dest
            fields.append(f)
            struct.pack_into('<i', placed, off, dest+add-va-off)
        result = pretty.compare(source, raw, fields)
        assert result['relocation_qualified'] and placed == raw, hex(va)
        rows[va] = dict(start=va, frame=frame, symbol=name, result=result, unwind=unwind,
                        source=source.hex(), target=raw.hex(), fields=fields, branches=branches)
    assert len(rows) == 49 and len(tables) == 7 and sum(len(r['branches']) for r in rows.values()) == 621
    return dict(sha256=target.SHA256, rows=list(rows.values()), tables=tables, literals=literals)


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    fs = target.Fdes(target.Image(blob))
    tools = pretty.image_tools(blob)
    read, got, dyn, dynname = tools
    row['references'](blob, tools, fs)
    parent, = json.loads((TRIAL/'census.json').read_bytes())['records']
    assert parent['start'] == 0x19f23f0
    for va in (RATE, DATE):
        for f in parent['relocations']:
            if f['symbol_va'] == va:
                site = parent['start']+f['offset']-1
                assert read(site, 5) == b'\xe8'+struct.pack('<i', va-site-5)
                print('FeeTrial', hex(site), '->', hex(va))
    a = objects(ROOT/'work/fees-trial-nested/a')
    result = compare(a, tools, fs, parent)
    assert result == compare(objects(ROOT/'work/fees-trial-nested/b'), tools, fs, parent)
    # The plain build keeps the instructions but changes six chrono Item tags.
    plain = objects(ROOT/'work/fees-trial-nested/plain')
    (unit, fn), = [v for k, v in plain.items() if 'NaiveDateVisitor' in k and 'visit_str' in k]
    visitor, = [r for r in result['rows'] if r['start'] == 0x2ce1990]
    assert span(unit, fn).hex() == visitor['source']
    pointer = next(ref for _, k, _, ref in refs(unit, fn[2]) if k == 2)
    items = date_items(*plain[pointer[0]], read, dyn)
    diff = [(i, old, new) for i, (old, new) in enumerate(zip(items, read(0x6405480, 192))) if old != new]
    assert diff == [(0, 2, 4), (24, 1, 2), (72, 2, 4), (96, 1, 2), (144, 2, 4), (168, 1, 2)]
    print('without chrono/alloc, same visit_str body, Item differences', diff)
    result['without_alloc'] = items.hex()

    # Replay with damaged code-adjacent data, including both table pointers.
    bad_bytes = [*JUMPS.values(), *LOCATIONS.values(), 0x6405480, 0x46c5e8, 0x4590f8,
                 0x1a2838, 0x1a1e24, 0x1085340+25, 0x1085ad8+25, *CONSTANTS.values()]
    bad_slots = [t+24 for t in result['tables']] + [0x64054b8, 0x6405500, 0x64e1b48,
                                                   0x64e25f0, 0x64e2228, 0x64e26c0]
    for addr in bad_bytes+bad_slots:
        def changed(start, size):
            data = bytearray(read(start, size))
            if start <= addr < start+size:
                data[addr-start] ^= 1
            return bytes(data)
        altered = dyn.copy()
        if addr in bad_slots:
            kind, index, addend = dyn[addr]
            altered[addr] = kind, index, addend+1
        try:
            compare(a, (changed, got, altered, dynname), fs, parent)
        except AssertionError:
            continue
        raise ValueError(hex(addr))
    print('rejected', len(bad_bytes), 'data or unwind changes and', len(bad_slots), 'moved pointers')
    total = raw = shifted = 0
    for r in result['rows']:
        va = r['start']
        body = bytes.fromhex(r['target'])
        code = bytearray.fromhex(r['source'])
        for f in r['fields']:
            o = f['offset']
            struct.pack_into('<i', code, o, f['symbol_va']+f['addend']-va-o)
        assert code == body and read(va-1, len(body)) != body != read(va+1, len(body))
        for f in r['fields']:
            other = code.copy()
            addr = f['symbol_va']
            if addr in result['tables']:
                addr = next(k for k in result['tables'] if result['tables'][k] != result['tables'][addr])
            else:
                addr += 1
            o = f['offset']
            struct.pack_into('<i', other, o, addr+f['addend']-va-o)
            assert other != body
            shifted += 1
        for bit in range(8*len(body)):
            other = code.copy()
            other[bit//8] ^= 1 << (bit%8)
            assert other != body
        raw += r['result']['raw_equal_bytes']
        total += len(body)
        print(hex(va), r['result']['raw_equal_bytes'], '/', len(body), 'placed', len(r['fields']),
              'dispatch', len(r['branches']), 'FDE', hex(r['frame']['fde']))
    print('two builds', len(result['rows']), 'FDEs', raw, 'raw', total, 'placed',
          shifted, 'wrong destinations and', total*8, 'bit flips rejected')
    path = HERE/'census.json'
    out = (json.dumps(result, separators=(',', ':'))+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(out)
    assert path.read_bytes() == out


if __name__ == '__main__':
    main()
