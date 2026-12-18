"""RE-004 #3913. Place FeeTrial visitor calls and four Expected tables."""
from pathlib import Path
import json
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TRIAL = ROOT/'research/work-items/RE-004-fees-trial-reader'
base = runpy.run_path(str(TRIAL/'numbers.py'))
refs, span = base['refs'], base['span']
target, pretty = base['target'], base['pretty']
PARENT = 0x342c8a0
TABLES = {PARENT: (0x6475158, 0x3c4d2b0, 0x7b9abe, b'struct FeeTrial'),
          0x345e880: (0x6474d18, 0x3c4cf30, 0x454c20, b'field identifier')}


DIRECT = 0x19f23f0
DIRECT_TABLES = {False: (0x643be58, 0x292dc50, 0x7b9abe, b'struct FeeTrial'),
                 True: (0x643d8d8, 0x292ca50, 0x454c20, b'field identifier')}
DIRECT_VISITS = {0x283df90: 'bytes', 0x284d0e0: 'newtype_struct', 0x285bb50: 'str',
                 0x284e1c0: 'newtype_struct', 0x28502f0: 'map', 0x2856180: 'seq'}


def rebuild(run, tools, fs, comparison, record):
    read, got, dyn, dynname = tools
    units = [pretty.parse(x.read_bytes()) for x in
             sorted((ROOT/'work/fees-trial-reader'/run).glob('fee.libmodel.*.rcgu.o'))]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    rows, controls, bodies = [], [], bytearray()
    tables = {}
    customs = {}
    direct = [h for h in record['helpers'] if h['start'] in DIRECT_VISITS]
    assert {h['start'] for h in direct} == set(DIRECT_VISITS)
    for h in comparison['visitors'] + direct:
        va = h['start']
        u, s = defs[h['symbol']]
        field = 'FieldVisitor' in s[0]
        if va in DIRECT_VISITS:
            caller = DIRECT
            assert record['start'] == caller and any(f['symbol_va'] == va for f in record['relocations'])
            assert field == (va in (0x284e1c0, 0x28502f0, 0x2856180))
            group, index = DIRECT_TABLES, field
            display, error = 0x2d49fb0, 0x18be120
            method = DIRECT_VISITS[va]
            assert 'visit_'+method in s[0]
        else:
            parent, = [r for r in comparison['parents'] if any(b[-1] == va for b in r['bindings'])]
            caller = parent['start']
            assert field == (caller != PARENT)
            group, index = TABLES, caller
            display, error = 0x452a050, 0x3046740
            method, = [m for m in base['VISITS'][caller][1] if 'visit_'+m in s[0]]
        table, fmt, literal, text = group[index]
        code = span(u, s)
        assert h['source_hex'] == code.hex() and s[1] == 2 and code == u[1][s[2]]
        frame = fs.range_of(va)
        assert frame == h['frame'] and frame['start'] == va and frame['end'] == va+len(code)
        raw = read(va, len(code))
        assert h['target_hex'] == raw.hex()
        fde = base['support']['frame_check'](u, s[2], s[0], frame, tools, None)
        fields, placed = [], bytearray(code)
        for off, kind, a, sym in refs(u, s[2]):
            key = sym[0] or u[0][sym[2]]['name']
            assert a == -4 and code[off:off+4] == bytes(4)
            if 'Unexpected' in key:
                label, dest = 'Unexpected display', 0x64dfed0
                assert kind == 9 and dyn[dest] == (8, 0, 0x5c4f380)
                assert got['address'] <= dest < got['address']+got['size']
            elif '8Expected' in key:
                label, dest = 'Expected display', display
                assert kind == 2 and fs.range_of(dest)['end'] == dest+16
                assert span(*defs[key]) == read(dest, 16)
            elif '6custom' in key:
                label, dest = 'custom', error
                assert kind == 4 and fs.range_of(dest)['end'] == dest+154
                unit, fun = defs[key]
                source = span(unit, fun)
                helper = bytearray(source)
                bindings = []
                sites = {'format_inner': (0x64df6e8, 0x141e3a0), '_rjem_malloc': (0x64df480, 0x6355830),
                         'memcpy': (0x64df508, None), 'handle_error': (0x64df498, 0x141e264)}
                for j, k, add, ref in refs(unit, fun[2]):
                    assert k == 9 and add == -4 and helper[j:j+4] == bytes(4)
                    (slot, end), = [v for name, v in sites.items() if name in ref[0]]
                    if end is None:
                        assert dyn[slot] == (6, 7, 0) and dynname(7) == 'memcpy'
                    else:
                        assert dyn[slot] == (8, 0, end)
                    struct.pack_into('<i', helper, j, slot-dest-j-4)
                    bindings.append((j, ref[0], slot, end))
                assert len(bindings) == 4 and helper == read(dest, 154)
                customs[dest] = dict(start=dest, source=source.hex(), linked=helper.hex(), bindings=bindings)
            else:
                unit, obj = (u, sym) if sym[2] else defs[key]
                value = span(unit, obj)
                assert kind == 2
                if len(value) == 30:
                    label, dest = 'invalid type', 0x44f07a
                    assert value == read(dest, 30) == b'\x0einvalid type: \xc0\x0b, expected \xc0\x00'
                else:
                    label, dest = 'Expected table', table
                    assert value == read(table, 32) and dyn[table+24] == (8, 0, fmt)
                    (j, k, add, formatter), = refs(unit, obj[2])
                    assert (j, k, add) == (24, 1, 0) and '8Expected3fmt' in formatter[0]
                    v, fn = defs[formatter[0]]
                    (x, typ, bias, ref), = refs(v, fn[2])
                    assert (x, typ, bias) == (14, 2, -4)
                    assert span(v, ref) == read(literal, len(text)) == text
                    linked = bytearray(span(v, fn))
                    assert len(linked) == 25 and linked[14:18] == bytes(4)
                    struct.pack_into('<i', linked, x, literal-fmt-18)
                    assert fs.range_of(fmt)['end'] == fmt+25 and linked == read(fmt, 25)
                    tables[table] = dict(fmt=fmt, slot=table+24, literal=literal, text=text.decode(),
                                         source=span(v, fn).hex(), target=linked.hex())
            fields.append(dict(offset=off, kind=kind, width=4, addend=a, symbol=key, label=label, symbol_va=dest))
            struct.pack_into('<i', placed, off, dest+a-va-off)
        assert placed == raw and [f['label'] for f in fields] == [
            'Expected table', 'Unexpected display', 'Expected display', 'invalid type', 'custom']
        result = pretty.compare(code, raw, fields)
        assert result['relocation_qualified']
        for bit in range(8*len(raw)):
            trial = placed.copy()
            trial[bit//8] ^= 1 << (bit%8)
            assert trial != raw
        for f in fields:
            trial = placed.copy()
            o = f['offset']
            addr = f['symbol_va']+8
            if f['label'] == 'Expected table':
                addr, = [v[0] for v in group.values() if v[0] != table]
            struct.pack_into('<i', trial, o, addr-va-o-4)
            assert trial != raw
        row = dict(start=va, end=va+len(code), parent=caller, method='visit_'+method, symbol=s[0],
                   frame=frame, unwind=fde, target_hex=raw.hex(), target_body_sha256=pretty.sha(raw),
                   source_body_sha256=pretty.sha(code), result=result, relocations=fields)
        if not field:
            row['source_offset'] = len(bodies)
            bodies.extend(code)
            rows.append(row)
        else:
            controls.append(row)
    assert len(rows) == 15 and len(controls) == 11 and len(tables) == 4 and len(customs) == 2
    return bytes(bodies), dict(records=rows, controls=controls, customs=customs, tables=tables,
                               target_sha256=target.SHA256, source_sha256=pretty.sha((TRIAL/'model.rs').read_bytes()))


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs, tools = target.Fdes(img), pretty.image_tools(blob)
    record, = json.loads((TRIAL/'census.json').read_bytes())['records']
    comparison = json.loads((TRIAL/'numbers.json').read_bytes())
    for run in ('a', 'b'):
        assert json.loads(json.dumps(base['place'](run, blob, fs, record))) == comparison
    bodies, doc = rebuild('a', tools, fs, comparison, record)
    assert (bodies, doc) == rebuild('b', tools, fs, comparison, record)
    assert len({r['source_body_sha256'] for r in doc['records']}) == 15
    for label in ('records', 'controls'):
        rows = doc[label]
        total = sum(r['end']-r['start'] for r in rows)
        print(label, len(rows), 'raw', sum(r['result']['raw_equal_bytes'] for r in rows),
              'placed', total, 'bits rejected', total*8, 'bad bindings', 5*len(rows))
        for r in rows:
            v, parent = r['start'], r['parent']
            sites = [a for a, b in base['reader']['calls'](img, fs, parent) if b == v]
            assert sites
            r['sites'] = sites
            if parent in (PARENT, DIRECT):
                assert target.callers(img, fs, v) == [parent]
            print(r['method'], hex(v), hex(r['end']), 'FDE', hex(r['frame']['fde']),
                  'raw', r['result']['raw_equal_bytes'], 'calls', *map(hex, sites))
    for table, entry in doc['tables'].items():
        print('Expected', hex(table), hex(entry['fmt']), hex(entry['literal']), entry['text'])
    for va, custom in doc['customs'].items():
        print('custom', hex(va), len(custom['bindings']), 'GOT fields')
    for file, content in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', bodies)]:
        if sys.argv[1:] == ['--write']:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content


if __name__ == '__main__':
    main()
