"""RE-004 #3913. JSON Option<UserFeeState>, static #115 ELF VAs."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-004-fees-day-pretty'))
from census import calls, pretty, target

WINDOW_PREFIX = 'node115-fees-optional-state-'
VA, SIZE = 0x22a74f0, 462
LONG = 0x401e9c0
COPY = 0x4515be0
PARENT = 0x1ef6e90
READER, ERROR = 0x1e93670, 0x1d77b20
DEST = [(252, 2, 'UserFeeState', 0x5ff7ab), (259, 2, 'field names', 0x6440690),
        (278, 4, 'deserialize_struct', READER), (412, 4, '5error', ERROR),
        (452, 2, 'Location', 0x642d958), (458, 9, 'panic_const_add_overflow', 0x64df520)]


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    evidence, data = base + '/census.json', base + '/bodies.bin'
    windows = []
    for i, (r, va, n, label) in enumerate(zip(records, [VA, READER, LONG], [SIZE, 3049, 3114],
            ['serde_core Option<UserFeeState>', 'serde_json deserialize_struct UserFeeState',
             'serde_json deserialize_struct UserFeeState with inline ErrorCode cleanup'], strict=True)):
        assert r['start'] == va and r['end'] == va+n and r['result']['relocation_qualified']
        windows.append(dict(id=WINDOW_PREFIX + format(va, 'x'), target='node115', component='fees',
                            dependency='vendored-crates', label=label,
                            start=va, end=va+n, target_body_sha256=r['target_body_sha256'],
                            source_kind='Rust 1.95.0 ThinLTO', boundary_basis='Full .text FDE and post-LTO STT_FUNC',
                            source=dict(path=data, encoding='binary', offset=r['source_offset'], length=n,
                                        body_sha256=r['source_body_sha256']),
                            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def extract(run):
    objects = sorted((ROOT/'work/fees-optional-state'/run).glob('fee.fee.*.rcgu.o'))
    refs, funcs = {}, {}
    for obj in objects:
        secs, data, names, syms = pretty.parse(obj.read_bytes())
        for sym, kind, idx, value, n in syms:
            if not n or not idx or kind not in (1, 2):
                continue
            if kind == 1 and n not in (12, 24, 64):
                continue
            fields = []
            rela = names.get('.rela'+secs[idx]['name'])
            for off, info, add in struct.iter_unpack('<QQq', data[rela] if rela else b''):
                name, _, sec, pos, size = syms[info >> 32]
                fields.append((off, info & 0xffffffff, add, name, data[sec][pos:pos+size]))
            if kind == 1:
                refs[sym] = data[idx][value:value+n], fields
                continue
            funcs[sym] = data[idx][value:value+n]
            if '12UserFeeState' not in sym or '6Option' not in sym or n != SIZE:
                continue
            assert '7StrRead' in sym and not value and n == len(data[idx])
            eh = data[names['.eh_frame']]
            pc, = [o for o, info, add in struct.iter_unpack('<QQq', data[names['.rela.eh_frame']])
                   if syms[info >> 32][2] == idx and not add and info & 0xffffffff == 2]
            length, ptr = struct.unpack_from('<II', eh, pc-8)
            cie = pc-4-ptr
            primary = sym, data[idx], fields, eh[pc-8:pc-4+length], eh[cie:cie+24]
    sym, body, fields, fde, cie = primary
    rels = []
    for (off, k, a, symbol, _), (offset, kind, label, addr) in zip(fields, DEST, strict=True):
        assert (off, k, a) == (offset, kind, -4) and body[off:off+4] == bytes(4)
        if k != 2:
            assert label in symbol
        item = dict(offset=off, width=4, kind=k, addend=a, label=label, symbol=symbol, symbol_va=addr)
        if k == 4:
            item.update(compiled_size=len(funcs[symbol]), compiled_sha256=pretty.sha(funcs[symbol]))
        rels.append(item)
    assert refs[fields[0][3]] == (b'UserFeeState', [])
    table, ptrs = refs[fields[1][3]]
    assert table == struct.pack('<QQ', 0, 1)*4
    assert [(o, k, a) for o, k, a, _, _ in ptrs] == [(16*i, 1, 0) for i in range(4)]
    keys = b''.join(b for _, _, _, _, b in ptrs)
    loc, [(off, kind, add, _, path)] = refs[fields[4][3]]
    assert (off, kind, add) == (0, 1, 0)
    n, line, column = struct.unpack_from('<QII', loc, 8)
    assert path[:n].endswith(b'serde_json-1.0.154/src/read.rs') and (line, column) == (597, 9)
    return sym, body, rels, fde, cie, table, keys, funcs[fields[2][3]]


DIRECT = {
    'peek_error': 0x1d75420, 'has_next_key': 0x1db9350, 'end_map': 0x1d77b70,
    'has_next_element': 0x1dbe700, 'ArrayVisitorAdj4_': 0x1e3f860, 'ignore_value': 0x1d75560,
    'deserialize_f64': 0x1e24050, '8FeeTrial': 0x22a6710, '9ErrorCode': 0x1daeb80,
    'end_seq': 0x1d77cf0, 'fix_position': 0x2cf8390, 'peek_invalid_type': 0x1d76fd0,
    '6custom': 0x2e31fb0, '6Result': 0x1d92520, '_Unwind_Resume': 0x63f0a50,
}
IO_DIRECT = {
    'peek_error': 0x3ef1a90, 'has_next_key': 0x3f479f0, 'end_map': 0x3ef34a0,
    'has_next_element': 0x3f4cb30, 'ArrayVisitorAdj4_': 0x3fd50f0, 'ignore_value': 0x3ef1b00,
    'deserialize_f64': 0x3fbc520, '8FeeTrial': 0x4518790, '3std2io5error5Error': 0x3f38b20,
    'end_seq': 0x3ef3560, 'fix_position': 0x4671240, 'peek_invalid_type': 0x3ef2ab0,
    '6custom': 0x46f32c0, '6Result': 0x3f1aa60, '_Unwind_Resume': 0x63f0a50,
}
SLOTS = {
    'parse_str': (0x64e08f8, 0x5c56b60), '_rjem_sdallocx': (0x64df4a0, 0x635de30),
    'panic_const_add_overflow': (0x64df520, 0x1681da0),
    'panic_const_sub_overflow': (0x64df848, 0x1681e40),
    'panic_in_cleanup': (0x64df4c0, 0x1680cab),
}
LITERALS = {b't': 0x5d2391, b'b': 0x5d1ffd, b'r': 0x5d221c, b's': 0x5d1e84,
            b'\x11duplicate field \x60\xc0\x01\x60\x00': 0x43351a}
LOCATION = {(597, 9): (0x64229e8, 0x4365e0, 570, b'read.rs'),
            (1849, 17): (0x6424458, 0x443bc0, 1849, b'de.rs'),
            (1838, 17): (0x6424440, 0x443bc0, 1838, b'de.rs')}


def reader(run, fs, img, tools):
    import runpy
    import capstone
    shared = runpy.run_path(str(HERE.parent/'RE-004-fees-user-row/census.py'))
    read, got, dyn, _ = tools
    inline = run.startswith('io-')
    va, parent, size = (LONG, COPY, 3114) if inline else (READER, VA, 3049)
    direct = IO_DIRECT if inline else DIRECT
    literals = LITERALS.copy()
    locations = LOCATION.copy()
    if inline:
        literals.update({b't': 0x7c1ef9, b'b': 0x7c1b65, b'r': 0x7c1d84, b's': 0x7c19ec})
        for key, start in [((597, 9), 0x647dd08), ((1849, 17), 0x647f5e8), ((1838, 17), 0x647f5d0)]:
            locations[key] = (start, *locations[key][1:])
    method = 0x3c4d370 if inline else 0x292cd90
    raw = read(va, size)
    frame = fs.range_of(va)
    assert (frame['start'], frame['end']) == (va, va+len(raw))
    funcs = {}
    defs = pretty.definitions(sorted((ROOT/'work/fees-optional-state'/run).glob('fee.fee.*.rcgu.o')))
    for obj in sorted((ROOT/'work/fees-optional-state'/run).glob('fee.fee.*.rcgu.o')):
        sections, payloads, names, symbols = parsed = pretty.parse(obj.read_bytes())
        for name, k, i, start, n in symbols:
            if k == 2 and n:
                funcs[name] = payloads[i][start:start+n]
                if '12UserFeeState' in name and 'deserialize_struct' in name:
                    unit = parsed, i, name
                if '12UserFeeState' in name and '8Expected3fmt' in name:
                    fmt = name
                    o, x, a = struct.unpack('<QQq', payloads[names['.rela'+sections[i]['name']]])
                    assert (o, x & 0xffffffff, a) == (14, 2, -4)
                    assert payloads[symbols[x >> 32][2]] == b'struct UserFeeState'
    (secs, data, names, syms), idx, symbol = unit
    body = funcs[symbol]
    assert body == data[idx] and len(body) == len(raw)
    def relocations(section):
        return struct.iter_unpack('<QQq', data[names['.rela'+secs[section]['name']]])
    eh = data[names['.eh_frame']]
    ehrefs = {off: (syms[x >> 32][2], x & 0xffffffff, a) for off, x, a in relocations(names['.eh_frame'])}
    pc, = [o for o, v in ehrefs.items() if v == (idx, 2, 0)]
    length, ptr = struct.unpack_from('<II', eh, pc-8)
    cie = pc-4-ptr
    li = names['.gcc_except_table.'+symbol]
    assert ehrefs[pc+9] == (li, 2, 0) and '.rela.gcc_except_table.'+symbol not in names
    unwind = shared['unwind'](frame, eh[pc-8:pc-4+length], eh[cie:cie+32], data[li], tools)
    ins = {i.address for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw, va)}
    fields, jumps = [], []
    placed = bytearray(body)
    for off, info, add in relocations(idx):
        sym, _, sec, pos, n = syms[info >> 32]
        sym = sym or secs[sec]['name']
        k = info & 0xffffffff
        assert k in (2, 4, 9) and body[off:off+4] == bytes(4)
        assert add == (72 if off == 0x2ee else -4)
        field = dict(offset=off, width=4, kind=k, addend=add, symbol=sym)
        if k == 4:
            label, = [s for s in direct if s in sym]
            addr = direct[label]
            if label != '_Unwind_Resume':
                fr = fs.range_of(addr)
                assert fr['start'] == addr
                helper = funcs[sym.removeprefix('.text.')]
                size = fr['end']-addr
                field.update(compiled_size=len(helper), target_size=size,
                             compiled_sha256=pretty.sha(helper), target_sha256=pretty.sha(read(addr, size)))
        elif k == 9:
            label, = [s for s in SLOTS if s in sym]
            addr, dest = SLOTS[label]
            assert got['address'] <= addr < got['address']+got['size']
            assert dyn[addr] == (8, 0, dest)
            field.update(relative_target=dest)
        elif off in (0x2ee, 0x316):
            addr, label = (0x7bffc8 if inline else 0x5d0678), 'key dispatch'
            assert data[sec] == bytes(152)
            if off == 0x2ee:
                for j, x, a in relocations(sec):
                    assert x & 0xffffffff == 2 and syms[x >> 32][2] == idx
                    assert j == 4*len(jumps)
                    delta = va+a-addr-j
                    assert struct.pack('<i', delta) == read(addr+j, 4)
                    dest = addr+j//76*76+delta
                    assert dest in ins
                    jumps.append(dest)
        elif off == (0xaf5 if inline else 0xaa1):
            addr, label = (0x6480020 if inline else 0x6424df0), 'Expected table'
            assert data[sec] == read(addr, 32)
            j, x, a = next(relocations(sec))
            assert (j, x & 0xffffffff, a, syms[x >> 32][0]) == (24, 1, 0, fmt)
            assert dyn[addr+24] == (8, 0, method)
            code = bytearray(funcs[fmt])
            assert fs.range_of(method)['end'] == method+25
            struct.pack_into('<i', code, 14, 0x7b9b87-method-18)
            assert code == read(method, 25) and read(0x7b9b87, 19) == b'struct UserFeeState'
        elif off == (0xb50 if inline else 0xaff):
            addr, label = (0x46dd7f0 if inline else 0x24a7c50), 'Display'
            assert label in sym and fs.range_of(addr)['start'] == addr
        elif off >= (0xb7f if inline else 0xb30):
            label = 'Location'
            _, length, line, col = struct.unpack('<QQII', data[sec])
            addr, path, target_line, file = locations[line, col]
            j, x, a = next(relocations(sec))
            assert (j, x & 0xffffffff) == (0, 1)
            _, _, pathsec, start, _ = syms[x >> 32]
            assert data[pathsec][start+a:start+a+length].endswith(b'serde_json-1.0.154/src/'+file)
            assert dyn[addr] == (8, 0, path)
            n, ln, column = struct.unpack('<QII', read(addr+8, 16))
            assert (ln, column) == (target_line, col) and read(path, n).endswith(b'serde_json/src/'+file)
        else:
            literal = data[sec][pos:pos+n or None] if sec else defs[sym][1]
            addr = literals[literal]
            assert read(addr, len(literal)) == literal
            label = 'duplicate field' if len(literal)>1 else literal.decode()
        field.update(label=label, symbol_va=addr)
        fields.append(field)
        struct.pack_into('<i', placed, off, addr+add-va-off)
    assert set(direct) == {f["label"] for f in fields if f["kind"] == 4}
    assert placed == raw and len(jumps) == 38 and jumps[:19] == jumps[19:]
    assert [j-va for j in jumps[:19]] == [0x323]+[0x380]*15+[0x459, 0x3fd, 0x4b5]
    assert calls(img, fs, va) == [(va+f['offset']-1, f['symbol_va']) for f in fields if f['kind']==4]
    masks = [{k: f[k] for k in ('offset', 'width', 'kind', 'addend', 'label')} for f in fields]
    metrics = pretty.compare(body, raw, masks)
    assert metrics['relocation_qualified']
    for i in range(len(raw)*8):
        bad = bytearray(raw)
        bad[i//8] ^= 1 << (i%8)
        assert bad != placed
    units = []
    helper_rows = []
    wanted = {f['symbol'].removeprefix('.text.'): f['symbol_va'] for f in fields
              if 'compiled_size' in f and f['compiled_size'] == f['target_size']}
    assert len(wanted) == 13, wanted
    for obj in sorted((ROOT/'work/fees-optional-state'/run).glob('fee.fee.*.rcgu.o')):
        secs, data, names, syms = unit = pretty.parse(obj.read_bytes())
        units.append(unit)
        for name, k, i, start, n in syms:
            if k != 2 or not n or name not in wanted:
                continue
            addr = wanted.pop(name)
            assert start == 0 and len(data[i]) == n
            masks = []
            if '.rela'+secs[i]['name'] in names:
                for o, x, a in relocations(i):
                    label, _, j, _, _ = syms[x >> 32]
                    masks.append(dict(offset=o, kind=x & 0xffffffff, width=4, addend=a,
                                      label=label or secs[j]['name']))
            other = read(addr, n)
            comparison = pretty.compare(data[i], other, masks)
            assert comparison['relocation_qualified']
            helper_rows.append(dict(start=addr, size=n, fields=masks, result=comparison,
                                    source_hex=data[i].hex(), target_hex=other.hex()))
    assert not wanted
    units.extend(pretty.parse(o.read_bytes()) for o in sorted(
        (ROOT/'work/fees-optional-state'/run).glob('fee.serde_core-*.rcgu.o')))
    support = runpy.run_path(str(HERE/'support.py'))
    support['place'](helper_rows, fields, units, inline, fs, tools, SLOTS, shared['unwind'])
    return dict(source_offset=SIZE+(3049 if inline else 0), helpers=sorted(helper_rows, key=lambda x: x["start"]), start=va, end=va+len(raw), frame=frame, parent=parent, symbol=symbol,
                target_hex=raw.hex(), target_body_sha256=pretty.sha(raw), source_body_sha256=pretty.sha(body),
                relocations=fields, result=metrics, jumps=jumps, unwind=unwind)


def report_reader(record, body, img, fs):
    va = record['start']
    assert pretty.sha(body) == record['source_body_sha256']
    print('reader', hex(va), hex(record['end']), 'FDE', hex(record['frame']['fde']),
          'raw', record['result']['raw_equal_bytes'], '/', len(body), 'placed', len(body),
          'fields', len(record['relocations']), 'bit changes rejected', len(body)*8)
    print('38 dispatch entries, LSDA', hex(record['unwind']['lsda_va']))
    masked = {j for f in record['relocations'] for j in range(f['offset'], f['offset']+4)}
    hits = []
    for a, b in zip(fs.starts, fs.starts[1:]):
        if b-a < len(body):
            continue
        trial = img.read(a, len(body))
        if all(x == y or j in masked for j, (x, y) in enumerate(zip(body, trial))):
            if fs.range_of(a)['end'] == a+len(body):
                hits.append(a)
    print('reader hits', *map(hex, hits))
    assert hits == [va]
    for h in record['helpers']:
        print('bindings', hex(h['start']), *[hex(f['symbol_va']) for f in h['fields']])
        print('CFI extra nops', h['unwind'].get('extra_nops', 0),
              'LSDA', hex(h['unwind'].get('lsda_va', 0)), 'bit changes rejected', h['size']*8)
        print('support', hex(h['start']), h['size'], h['result']['relocation_qualified'])
    for f in record['relocations']:
        print(hex(f['offset']), f['label'], hex(f['symbol_va']), f['addend'])


def main():
    assert __debug__
    image = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    tools = pretty.image_tools(image)
    read, got, dyn, _ = tools
    frame = fs.range_of(VA)
    assert frame['start'] == VA and frame['end'] == VA+SIZE
    assert target.callers(img, fs, VA) == [PARENT]
    sites = [pc for pc, dst in calls(img, fs, PARENT) if dst == VA]
    assert sites == [0x1ef751f, 0x1ef777c]
    assert target.callers(img, fs, READER) == [VA]
    print('FDE', hex(frame['fde']), hex(VA), hex(VA+SIZE), 'caller', hex(PARENT), *map(hex, sites))
    result = extract('a')
    assert result == extract('b')
    sym, body, rels, obj, cie, table, keys, visitor = result
    assert read(0x5ff7ab, 12) == b'UserFeeState'
    assert table == read(0x6440690, 64)
    addresses = [0x5fe8db, 0x5fe98d, 0x5fe98e, 0x5fe819]
    for i, addr in enumerate(addresses):
        assert dyn[0x6440690+16*i] == (8, 0, addr)
    wire = b''.join(read(a, 1) for a in addresses)
    assert keys == wire == b'rbts'
    wrong = extract('wrong')
    assert wrong[1] == body and wrong[6] == b'rbtS' and wrong[6] != wire
    print('field table', keys, *map(hex, addresses), 'wrong table rejected with identical code')
    assert dyn[0x642d958] == (8, 0, 0x4365e0)
    assert read(0x642d960, 16) == struct.pack('<QII', 60, 570, 9)
    assert read(0x4365e0, 60).endswith(b'serde_json/src/read.rs')
    assert got['address'] <= 0x64df520 < got['address']+got['size']
    assert dyn[0x64df520] == (8, 0, 0x1681da0)
    assert fs.range_of(0x1681da0)['start'] == 0x1681da0
    assert calls(img, fs, VA) == [(VA+0x115, READER), (VA+0x19b, ERROR)]
    raw = read(VA, SIZE)
    masks = [{k: r[k] for k in ('offset', 'width', 'kind', 'addend', 'label')} for r in rels]
    metrics = pretty.compare(body, raw, masks)
    assert metrics['relocation_qualified']
    placed = bytearray(body)
    for r in rels:
        off, addr = r['offset'], r['symbol_va']
        struct.pack_into('<i', placed, off, addr-VA-off-4)
        print(hex(off), r['label'], hex(addr))
        if r['kind'] == 4:
            fr = fs.range_of(addr)
            assert fr['start'] == addr
            n = fr['end']-addr
            r.update(target_size=n, target_sha256=pretty.sha(read(addr, n)))
            print('  callee bytes compiled', r['compiled_size'], 'target', n)
    assert placed == raw
    for i in range(SIZE*8):
        bad = bytearray(raw)
        bad[i//8] ^= 1 << (i%8)
        assert bad != placed
    fde = frame['fde']
    linked = read(fde, len(obj))
    assert obj[:4] == linked[:4] and obj[8:12] == bytes(4) and obj[12:] == linked[12:]
    assert fde+8+struct.unpack_from('<i', linked, 8)[0] == VA
    assert cie == read(fde+4-struct.unpack_from('<I', linked, 4)[0], 24)
    print('two builds agree, raw', metrics['raw_equal_bytes'], '/', SIZE, 'placed', SIZE,
          'CIE and CFI equal, bit changes rejected', SIZE*8)
    masked = {i for r in rels for i in range(r['offset'], r['offset']+4)}
    copies = []
    for a, b in zip(fs.starts, fs.starts[1:]):
        if a == VA or b-a < SIZE:
            continue
        trial = img.read(a, SIZE)
        if any(x != y and j not in masked for j, (x, y) in enumerate(zip(body, trial))):
            continue
        if fs.range_of(a)['end'] == a+SIZE:
            copies.append(a)
    print('other copies', *map(hex, copies))
    assert copies == [0x4515be0]
    twin = calls(img, fs, copies[0])
    assert [x for _, x in twin] == [0x401e9c0, 0x3ef3450]
    assert fs.range_of(0x401e9c0)['end'] == 0x401e9c0+3114
    print('excluded copy destinations', *(hex(x) for _, x in twin))
    import runpy
    shared = runpy.run_path(str(HERE.parent/'RE-004-fees-user-row/census.py'))
    shared['references'](image, tools, fs)
    nested = reader('a', fs, img, tools)
    assert nested == reader('b', fs, img, tools)
    assert nested['target_body_sha256'] == rels[2]['target_sha256']
    assert nested['source_body_sha256'] == rels[2]['compiled_sha256']
    report_reader(nested, visitor, img, fs)
    rate, = [h for h in nested['helpers'] if h['start'] == 0x1e3f860]
    runpy.run_path(str(HERE/'support.py'))['reject_tuple'](
        ROOT/'work/fees-optional-state/tuple', pretty.parse, visitor, rate)
    assert target.callers(img, fs, COPY) == [0x4087d80]
    assert [a for a, b in calls(img, fs, 0x4087d80) if b == COPY] == [0x408835b, 0x40886f9]
    assert target.callers(img, fs, LONG) == [COPY]
    assert twin[0] == (COPY+0x115, LONG)
    longer = reader('io-a', fs, img, tools)
    assert longer == reader('io-b', fs, img, tools)
    io = extract('io-a')
    assert io == extract('io-b') and io[1] == body and io[6] == keys
    long_body = io[-1]
    assert len(long_body) == 3114 and pretty.sha(long_body) == longer['source_body_sha256']
    assert len(visitor) == 3049 and visitor != long_body[:3049]
    report_reader(longer, long_body, img, fs)
    runpy.run_path(str(HERE/'support.py'))['corrupt'](reader, img, fs, tools, nested, longer)
    rec = dict(source_offset=0, start=VA, end=VA+SIZE, frame=frame, parent=PARENT, sites=sites, symbol=sym,
               target_hex=raw.hex(), target_body_sha256=pretty.sha(raw), field_addresses=addresses,
               source_body_sha256=pretty.sha(body), relocations=rels, result=metrics,
               object_fde=obj.hex(), target_fde=linked.hex(), cie=cie.hex(), excluded_calls=twin)
    doc = dict(target_sha256=target.SHA256, source_sha256=pretty.sha((HERE/'state.rs').read_bytes()),
               records=[rec, nested, longer])
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body+visitor+long_body)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
