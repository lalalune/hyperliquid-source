"""RE-004 #3913. Rebuild and place the three callees of FeeTrial's Date string visitor."""
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
NESTED = Path('research/work-items/RE-004-fees-trial-nested')
lib = runpy.run_path(str(NESTED/'census.py'))
pretty, target, row = lib['pretty'], lib['target'], lib['row']
refs, span = lib['refs'], lib['span']

PARSE, DATE, ERROR = 0x1620be0, 0x1627430, 0x18bdf30
ENTRIES = {PARSE: '14parse_internal17h', DATE: '13to_naive_date17h', ERROR: '10ParseErrorE'}
SETTERS = {
    '10set_hour12': 0x1621980, '10set_minute': 0x16219c0, '10set_second': 0x1621a00,
    '11set_isoweek': 0x1621a40, '11set_isoyear': 0x1621a80, '11set_ordinal': 0x1621ab0,
    '13set_timestamp': 0x1621af0, '14set_nanosecond': 0x1621b20, '16set_year_div_100': 0x1621b60,
    '16set_year_mod_100': 0x1621b90, '17set_week_from_mon': 0x1621bc0, '17set_week_from_sun': 0x1621bf0,
    '19set_isoyear_div_100': 0x1621c20, '19set_isoyear_mod_100': 0x1621c50, '7set_day': 0x1621c80,
    '8set_hour': 0x1621cc0, '8set_year': 0x1621d20, '9set_month': 0x1621d50,
}
DIRECT = {'trim_start_matches17h1271': 0x16288c0, 'trim_start_matches17had79': 0x1628740,
          '15timezone_offset17': 0x1625210, 'trim_start_matches17h4bc': 0x1628a40,
          'scan6number17': 0x161f900, 'scan4char17': 0x1625ce0, 'timezone_offset_282217': 0x1625790,
          'comment_282217': 0x1624e80, '14parse_internal17': PARSE, '8set_hour': 0x1621cc0, 'resolve_week_date': 0x1627320,
          'do_reserve_and_handle': 0x231e050, '_Unwind_Resume': 0x63f0a50}
GOT = {
    '10nanosecond': (0x64e1b18, 0x1624bc0), '16nanosecond_fixed': (0x64e1b40, 0x1625550),
    'days_from_sunday': (0x64e1b20, 0x1621940), 'number_from_monday': (0x64e1b28, 0x1621900),
    'parse_rfc2822': (0x64e1b00, 0x161fa20), 'parse_rfc3339_relaxed': (0x64e1b30, 0x1621730),
    'short_weekday': (0x64e1b08, 0x1625100), 'short_month0': (0x64e1b10, 0x1624fb0),
    'short_or_long_month0': (0x64e1b38, 0x1625680), 'slice_error_fail': (0x64df670, 0x16806c0),
    'from_yof': (0x64e0bc0, 0x162ab10), 'from_isoywd_opt': (0x64e1b50, 0x1628dd0),
    'panic_bounds_check': (0x64df620, 0x1680cbf), 'panic_const_sub': (0x64df848, 0x1681e40),
    'panic_const_add': (0x64df520, 0x1681da0), 'panic_const_shr': (0x64e0820, 0x1681e20),
    '5panic': (0x64df730, 0x1680e60), '_rjem_sdallocx': (0x64df4a0, 0x635de30),
    'WHITESPACE_MAP': (0x64dfc30, 0x479266), 'bcmp': (0x64df9f8, None), 'memcpy': (0x64df508, None),
}
LOC = {324: 0x6404510, 313: 0x64044f8, (45, 11): 0x6404480, 35: 0x6404498,
       417: 0x6404558, 369: 0x6404540, 372: 0x6404528, 422: 0x6404570, 156: 0x6405188,
       446: 0x64055e8, 264: 0x6405360, 325: 0x6405450, 335: 0x6405438, 42: 0x64058c0,
       (45, 53): 0x6405908, (102, 15): 0x64058d8, 51: 0x64058f0,
       244: 0x6405020, 235: 0x6405008, 214: 0x6404fd8, 229: 0x6404ff0, 257: 0x6405038,
       276: 0x6405050, 76: 0x6405068, 121: 0x6404fc0, (102, 11): 0x6404fa8, 136: 0x6405080,
       138: 0x6405098, 129: 0x64044e0, 107: 0x64044b0, 120: 0x64044c8, 570: 0x6404630,
       578: 0x6404720, 18: 0x6404468, 165: 0x6405210, 295: 0x6405170, 338: 0x6404f60,
       340: 0x6404f90, 341: 0x6404f78}
FILES = {'format/parse.rs': (0x43287f, 64), 'format/scan.rs': (0x443ce4, 63),
         'format/mod.rs': (0x4328c0, 62), 'naive/date/mod.rs': (0x44583a, 66),
         'naive/internals.rs': (0x434576, 67), 'naive/isoweek.rs': (0x43cbd5, 65)}
MESSAGES = {b'input is out': 0x46c67d, b'premature': 0x46c707, b'input is not': 0x46c6ba,
            b'input contains': 0x46c6e6, b'no possible': 0x46c692, b'trailing': 0x46c71d,
            b'bad or': 0x457e60, b'internal error': 0x46c655}
CALENDAR = {400: 0x46be3b, 733: 0x46b995, 832: 0x46c2a8}
WEEK = [0x46b809, 0x459f50, 0x46b80c, 0x46b812, 0x46b809, 0x46b817, 0x46b809]


MONTH = [0x45a1a0, 0x46b7f0, 0x46b7f5, 0x46b7f7, None, 0x46b7f9, 0x46b7fa,
         0x46b7fb, 0x46b7fe, 0x45a17c, 0x46b804, 0x46b804]
DISPATCH = {PARSE: (0x46b188, (0, 28, 108, 124), 204), ERROR: (0x4b7294, (0,), 32),
            0x1625100: (0x46b6d0, (0,), 72), 0x1624fb0: (0x46b684, (0,), 76),
            0x1625790: (0x46b718, (0,), 56)}


def resolve(mapping, key):
    value, = [v for token, v in mapping.items() if token in key]
    return value


def frame_check(u, idx, name, frame, tools):
    if frame['start'] == ERROR:
        return lib['base']['support']['frame_check'](u, idx, name, frame, tools, row['unwind'])
    read = tools[0]
    eh = u[2]['.eh_frame']
    pc, = [j for j, typ, add, r in refs(u, eh) if typ == 2 and not add and r[2] == idx]
    length, back = struct.unpack_from('<II', u[1][eh], pc-8)
    obj = u[1][eh][pc-8:pc+length-4]
    c = pc-4-back
    size = struct.unpack_from('<I', u[1][eh], c)[0]+4
    cie = u[1][eh][c:c+size]
    f = frame['fde']
    linked = read(f, 4+struct.unpack('<I', read(f, 4))[0])
    assert f+8+struct.unpack_from('<i', linked, 8)[0] == frame['start']
    assert cie == read(f+4-struct.unpack_from('<I', linked, 4)[0], size)
    assert obj[16] == linked[16] == 0 and '.gcc_except_table.'+name not in u[2]
    pad = len(obj)-len(linked)
    assert pad in (0, -4, 4) and obj[12:]+bytes(max(-pad, 0)) == linked[12:]+bytes(max(pad, 0)), hex(frame['start'])
    return dict(object_fde=obj.hex(), target_fde=linked.hex(), cie=cie.hex(), extra_nops=pad)


def build(run):
    folder = Path('work/fees-trial-nested')/run
    defs = lib['objects'](folder)
    for file in sorted(folder.glob('fee.core-*.rcgu.o')):
        u = pretty.parse(file.read_bytes())
        for s in u[3]:
            if s[2] and s[4] and 'WHITESPACE_MAP' in s[0]:
                defs[s[0]] = (u, s)
    return defs


def compare(defs, fs, tools, visitor):
    read, got, dyn, dynname = tools
    todo, rows, data, locations = {}, {}, {}, {}
    for va, marker in ENTRIES.items():
        f, = [f for f in visitor['fields'] if f.get('relative_target', f['symbol_va']) == va]
        assert marker in f['symbol']
        todo[va] = f['symbol']

    def value_of(unit, sym):
        return span(unit, sym) if sym[2] else span(*defs[sym[0]])

    def constant(va, u, r, key):
        v, s = (u, r) if r[2] else defs[key]
        value = span(v, s)
        if len(value) == 24:
            zero, n, line, col = struct.unpack('<QQII', value)
            dest = LOC[(line, col) if line in (45, 102) else line]
            if va in (0x1625550, 0x1624bc0) and line in (35, 45):
                dest = {35: 0x6405240, 45: 0x6405228}[line]
            (off, kind, a, text), = refs(v, s[2])
            assert (zero, off, kind) == (0, 0, 1)
            path = value_of(v, text)[a:a+n]
            suffix, = [x for x in FILES if path.endswith(('chrono-0.4.38/src/'+x).encode())]
            address, length = FILES[suffix]
            assert read(dest, 24) == struct.pack('<QQII', 0, length, line, col)
            assert dyn[dest] == (8, 0, address)
            assert read(address, length).endswith(('chrono/src/'+suffix).encode())
            locations[dest] = (suffix, line, col, address)
            return dest
        if 'LONG_WEEKDAY_SUFFIXES' in key or (va == 0x1625680 and len(value) == 192):
            dest, pointers = (0x64051a0, WEEK) if len(value) == 112 else (0x64050b0, MONTH)
            slots = [(16*i, a) for i, a in enumerate(pointers) if a is not None]
            for (off, kind, a, text), (expected, address) in zip(refs(v, s[2]), slots, strict=True):
                assert (off, kind) == (expected, 1)
                n, = struct.unpack_from('<Q', value, off+8)
                assert dyn[dest+off] == (8, 0, address)
                data[address] = value_of(v, text)[a:a+n]
                assert data[address] == read(address, n)
        elif va == 0x1621730:
            dest, address = {168: (0x6404588, 0x46b270), 216: (0x6404648, 0x46b271)}[len(value)]
            for (off, kind, a, text), exp in zip(refs(v, s[2]), [56, 128], strict=True):
                assert (off, kind) == (exp, 1) and dyn[dest+off] == (8, 0, address)
                data[address] = value_of(v, text)[a:a+1]
                assert data[address] == read(address, 1)
        elif len(value) == 80:
            dest = {0x1625550: 0x46b7a0, 0x1624bc0: 0x46b750}[va]
        elif va == 0x161f900:
            dest = 0x46b254
        elif va == ERROR:
            dest, = [addr for prefix, addr in MESSAGES.items() if value.startswith(prefix)]
        else:
            dest = 0x46c7c2 if va == 0x162ab10 else CALENDAR[len(value)]
        assert read(dest, len(value)) == value
        data[dest] = value
        return dest

    while todo:
        va, name = todo.popitem()
        u, s = defs[name]
        source = span(u, s)
        frame = fs.range_of(va)
        assert s[1] == 2 and source == u[1][s[2]]
        assert frame['start'] == va and frame['end'] == va+len(source), hex(va)
        raw = read(va, len(source))
        unwind = frame_check(u, s[2], name, frame, tools)
        fields, jumps, placed = [], [], bytearray(source)
        for o, k, a, r in refs(u, s[2]):
            key = r[0] or u[0][r[2]]['name']
            f = dict(offset=o, kind=k, width=4, addend=a, symbol=key)
            assert placed[o:o+4] == bytes(4) and k in (2, 4, 9)
            follow = False
            if k == 9:
                dest, end = resolve(GOT, key)
                assert got['address'] <= dest < got['address']+got['size']
                if end is None:
                    typ, index, add = dyn[dest]
                    assert (typ, add, dynname(index)) == (6, 0, key)
                else:
                    assert dyn[dest] == (8, 0, end)
                    f['relative_target'] = end
                    if end == 0x479266:
                        data[end] = value_of(u, r)
                        assert data[end] == read(end, 256)
                    else:
                        assert fs.range_of(end)['start'] == end
                        follow = 0x161fa20 <= end <= 0x162ab10
            elif k == 4 or key.startswith('.text.'):
                if 'to_naive_date28_' in key:
                    end = {219: 0x1627b00, 227: 0x1627c70, 134: 0x1627be0}[defs[key.removeprefix(".text.")][1][4]]
                else:
                    end = resolve(SETTERS if k == 2 else DIRECT, key)
                dest = end
                if dest != 0x63f0a50:
                    assert fs.range_of(end)['start'] == end
                follow = end not in (0x231e050, 0x63f0a50)
            elif key.startswith('.rodata.') and name in key:
                dest, bases, size = DISPATCH[va]
                assert a+4 in bases and span(u, r) == bytes(size)
                if not jumps:
                    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
                    starts = {ins.address for ins in cs.disasm(raw, va)}
                    for j, typ, add, ref in refs(u, r[2]):
                        assert (j, typ, ref[2]) == (4*len(jumps), 2, s[2])
                        delta = va+add-dest-j
                        branch = dest+max(b for b in bases if b <= j)+delta
                        assert branch in starts and read(dest+j, 4) == struct.pack('<i', delta)
                        jumps.append(branch)
                    assert 4*len(jumps) == size
            else:
                dest = constant(va, u, r, key)
            if follow:
                symbol = key.removeprefix('.text.')
                if end in rows:
                    assert rows[end]['symbol'] == symbol
                else:
                    assert todo.setdefault(end, symbol) == symbol
            assert a == -4 or (va == PARSE and dest == 0x46b188) or (
                va == 0x1621730 and (dest, a) in [(0x6404588, 164), (0x6404648, 212)])
            f['symbol_va'] = dest
            fields.append(f)
            struct.pack_into('<i', placed, o, dest+a-va-o)
        assert placed == raw, hex(va)
        rows[va] = dict(start=va, frame=frame, unwind=unwind, symbol=name, source=source.hex(),
                        target=raw.hex(), fields=fields, jumps=jumps, result=pretty.compare(source, raw, fields))
    return dict(sha256=target.SHA256, rows=list(rows.values()), locations=locations,
                data={a: b.hex() for a, b in data.items()})


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    blob = Path(target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    fs = target.Fdes(target.Image(blob))
    tools = pretty.image_tools(blob)
    row['references'](blob, tools, fs)
    visitor, = [r for r in json.loads((NESTED/'census.json').read_bytes())['rows'] if r['start'] == 0x2ce1990]
    assert tools[0](visitor['start'], 340).hex() == visitor['target']
    defs = build('a')
    result = compare(defs, fs, tools, visitor)
    assert result == compare(build('b'), fs, tools, visitor)
    plain = build('plain')
    control = {}
    for addr, token in ENTRIES.items():
        (unit, sym), = [v for key, v in plain.items() if token in key and (addr != ERROR or '6custom' in key)]
        code = span(unit, sym)
        fr = fs.range_of(addr)
        body = tools[0](addr, fr['end']-addr)
        fields = [dict(offset=o, width=4, kind=t, addend=a, symbol=r[0] or unit[0][r[2]]['name'])
                  for o, t, a, r in refs(unit, sym[2])]
        equal = len(body) == len(code)
        if equal:
            assert pretty.compare(code, body, fields)['relocation_qualified']
        else:
            assert addr == PARSE and (len(code), len(body)) == (2938, 2888)
        control[addr] = dict(symbol=sym[0], source=code.hex(), target_size=len(body), fields=fields)
        print('without alloc', hex(addr), len(code), '/', len(body), 'fields', len(fields))
    result['plain'] = control
    rows = result['rows']
    assert len(rows) == 44 and len(result['locations']) == 41, (len(rows),len(result['locations']))
    raw = linked = fields = exact = jumps = 0
    for r in rows:
        va = r['start']
        body = bytes.fromhex(r['target'])
        code = bytearray.fromhex(r['source'])
        same = code == body
        for f in r['fields']:
            off = f['offset']
            struct.pack_into('<i', code, off, f['symbol_va']+f['addend']-va-off)
        assert code == body
        for f in r['fields']:
            bad = code.copy()
            off = f['offset']
            struct.pack_into('<i', bad, off, f['symbol_va']+f['addend']-va-off+1)
            assert bad != body
        assert tools[0](va-1, len(body)) != body != tools[0](va+1, len(body))
        for b in range(8*len(code)):
            trial = code.copy()
            trial[b//8] ^= 1 << (b%8)
            assert trial != body
        exact += int(same)
        jumps += len(r['jumps'])
        fields += len(r['fields'])
        linked += len(code)
        raw += r['result']['raw_equal_bytes']
        print(hex(va), r['result']['raw_equal_bytes'], '/', len(code), 'fields', len(r['fields']),
              'FDE', hex(r['frame']['fde']), 'pad', r['unwind'].get('extra_nops', 0))
    print('two builds', len(rows), 'FDEs', exact, 'raw equal', raw, 'raw bytes', linked,
          'placed', fields, 'shifted fields and', linked*8, 'bit flips rejected', jumps, 'dispatch entries')
    read, got, dyn, dynname = tools
    error, = [r for r in rows if r['start'] == ERROR]
    for index, address in enumerate(error['jumps'][:7]):
        # mov imm32, r14d followed by lea rip + disp32, r15.
        block = read(address, 13)
        assert block[:2] == b'\x41\xbe' and block[6:9] == b'\x4c\x8d\x3d'
        length, = struct.unpack_from('<I', block, 2)
        string = address+13+struct.unpack_from('<i', block, 9)[0]
        text = read(string, length)
        assert result['data'][string] == text.hex()
        print('error', index, hex(address), hex(string), text.decode())
    lsda = error['unwind']
    print('LSDA', hex(lsda['lsda_va']), len(bytes.fromhex(lsda['lsda'])))
    corrupt = [*result['locations'], *result['data'], *(v[0] for v in DISPATCH.values()), lsda['lsda_va']]
    moves = [slot for slot, _ in GOT.values()]+[0x64051a0+i*16 for i in range(7)]
    moves.extend(0x64050b0+16*i for i, ptr in enumerate(MONTH) if ptr)
    moves.extend(t+i for t in (0x6404588, 0x6404648) for i in (56, 128))
    for addr in corrupt+moves:
        def changed(start, n):
            data = bytearray(read(start, n))
            if start <= addr < start+n:
                data[addr-start] ^= 1
            return bytes(data)
        modified = dyn.copy()
        if addr in moves:
            t, i, a = dyn[addr]
            modified[addr] = (t, i, a+1)
        try:
            compare(defs, fs, (changed, got, modified, dynname), visitor)
        except AssertionError:
            continue
        raise AssertionError(hex(addr))
    print('rejected', len(corrupt), 'data changes and', len(moves), 'dynamic relocation changes')
    out = (json.dumps(result, separators=(',', ':'), sort_keys=True)+'\n').encode()
    path = HERE/'calldata.json'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(out)
    assert path.read_bytes() == out


if __name__ == '__main__':
    main()
