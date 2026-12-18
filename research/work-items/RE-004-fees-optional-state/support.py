"""Place the 13 same-size helper bodies per UserFeeState reader. No registry credit."""
import struct

import capstone


# ELF VAs for the two codegen families. Choose by object symbol, never by
# extracting the displacement of the instruction under comparison.
EXTRA = {
    '13parse_integer': (0x1d76380, 0x3ef2440),
    '14ignore_integer': (0x1d76510, 0x3ef25d0),
    '7StrReadE5error': (0x1d77b20, 0x3ef3450),
    'do_reserve_and_handle': (0x231e050, 0x43bd910),
    '14invalid_length': (0x2cf1300, 0x45a8f80),
    '8FeeTrial': (0x1e72a10, 0x4011720),
}
GOT = {
    '_rjem_malloc': (0x64df480, 0x6355830),
    'handle_error': (0x64df498, 0x141e264),
    'format_inner': (0x64df6e8, 0x141e3a0),
    'panicking5panic': (0x64df730, 0x1680e60),
    '10ignore_str': (0x64e1328, 0x5c56dd0),
    'GT$12invalid_type': (0x64e0900, 0x5c54bd0),
    'ParserNumber12invalid_type': (0x64e1350, 0x5c50d80),
    '10make_error': (0x64e14f0, 0x5c53f00),
    'memcpy': (0x64df508, None),
}
EXPECTED = {
    'ArrayVisitorAdj4_': ((0x641fe30, 0x26a1700, 0x5f3ca7),
                         (0x647acb8, 0x38db9a0, 0x79ebad)),
    'PrimitiveVisitor': ((0x641ff00, 0x26a17a0, 0x945180),
                         (0x647b230, 0x38db900, 0x945180)),
}


def refs(unit, index):
    sections, data, names, symbols = unit
    key = names.get('.rela'+sections[index]['name'])
    for o, info, a in struct.iter_unpack('<QQq', data[key] if key else b''):
        yield o, info & 0xffffffff, a, symbols[info >> 32]


def span(unit, sym):
    _, _, i, pos, n = sym
    assert i
    return unit[1][i][pos:pos+n if n else None]


def frame_check(unit, idx, name, frame, tools, unwind):
    read = tools[0]
    _, data, names, _ = unit
    eh = names['.eh_frame']
    edges = {o: sym[2] for o, k, a, sym in refs(unit, eh) if k == 2 and not a}
    pc, = [off for off, dest in edges.items() if dest == idx]
    n, back = struct.unpack_from('<II', data[eh], pc-8)
    obj = data[eh][pc-8:pc-4+n]
    c = pc-4-back
    size = struct.unpack_from('<I', data[eh], c)[0]+4
    cie = data[eh][c:c+size]
    ls = names.get('.gcc_except_table.'+name)
    if ls is not None:
        assert edges[pc+9] == ls and '.rela.gcc_except_table.'+name not in names
        return unwind(frame, obj, cie, data[ls], tools)
    f = frame['fde']
    linked = read(f, 4+struct.unpack('<I', read(f, 4))[0])
    assert f+8+struct.unpack_from('<i', linked, 8)[0] == frame['start']
    assert cie == read(f+4-struct.unpack_from('<I', linked, 4)[0], size)
    # Both Option<FeeTrial> objects carry four more DW_CFA_nop bytes.
    pad = 4 if frame['start'] in (0x22a6710, 0x4518790) else 0
    assert len(obj) == len(linked)+pad and obj[12:] == linked[12:]+bytes(pad)
    return dict(object_fde=obj.hex(), target_fde=linked.hex(), cie=cie.hex(), extra_nops=pad)


def place(rows, fields, units, family, fs, tools, slots, unwind):
    read, got, dyn, dynname = tools
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[0] and s[2] and s[4]}
    calls = {f['symbol'].removeprefix('.text.'): f['symbol_va'] for f in fields if f['kind'] == 4}
    slots = dict(slots, **GOT)

    def data_reference(unit, ref, addr, i, out):
        if not ref[2]:
            unit, ref = defs[ref[0]]
        name, _, index, pos, _ = ref
        value = span(unit, ref)
        pointers = list(refs(unit, index))
        if name.startswith('.LCPI'):
            assert pos in (0, 16) and not pointers
            dest = 0x451210 if pos == 0 else 0x450170
            assert value[:16] == read(dest, 16)
            out['constant'] = value[:16].hex()
            return dest
        if len(value) == 132:
            assert value == bytes(132) and len(pointers) == 33
            dest = {0x1d75560: 0x5cf050, 0x1d76fd0: 0x5cf158,
                    0x3ef1b00: 0x7beb10, 0x3ef2ab0: 0x7beb94}[addr]
            cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            starts = {op.address for op in cs.disasm(unit[1][i], addr)}
            targets = []
            for off, kind, add, s in pointers:
                assert (off, kind, s[2]) == (4*len(targets), 2, i)
                branch = addr+add-off
                assert branch in starts and read(dest+off, 4) == struct.pack('<i', branch-dest)
                targets.append(branch)
            out['branches'] = targets
            return dest
        if len(value) == 48:
            base, keys = [(0x6440660, [0x5fe98d, 0x5fe81b, 0x5fe98f]),
                          (0x64767f0, [0x7b9b3b, 0x7b9b11, 0x7ba757])][family]
            assert value == struct.pack('<QQ', 0, 1)*3 == read(base, 48)
            for j, ((o, k, a, s), key) in enumerate(zip(pointers, keys, strict=True)):
                assert (o, k, a) == (16*j, 1, 0) and dyn[base+o] == (8, 0, key)
                assert span(unit, s) == read(key, 1) == b'bne'[j:j+1]
            out['keys'] = keys
            return base
        if len(value) == 32:
            (o, k, a, method), = pointers
            assert (o, k, a) == (24, 1, 0) and '8Expected3fmt' in method[0]
            tag, = [t for t in EXPECTED if t in method[0]]
            base, func, text = EXPECTED[tag][family]
            assert read(base, 32) == value and dyn[base+24] == (8, 0, func)
            u, s = defs[method[0]]
            code = bytearray(span(u, s))
            assert len(code) == 25 and fs.range_of(func)['end'] == func+25
            (o, k, a, literal), = refs(u, s[2])
            assert (o, k, a) == (14, 2, -4) and code[o:o+4] == bytes(4)
            string = span(u, literal) if literal[2] else span(*defs[literal[0]])
            assert string == read(text, len(string))
            assert string == (b'f64' if tag == 'PrimitiveVisitor' else b'an array of length 4')
            struct.pack_into('<i', code, o, text-func-o+a)
            assert code == read(func, 25)
            out.update(method=func, literal=text, message=string.decode(), linked_method=code.hex())
            return base
        if len(value) == 24:
            (o, k, a, s), = pointers
            assert (o, k, a) == (0, 1, 0)
            n, line, col = struct.unpack_from('<QII', value, 8)
            path = span(unit, s)[:n]
            if line == 597:
                option = addr in (0x22a6710, 0x4518790)
                base = [(0x64229e8, 0x642d958), (0x647dd08, 0x648f428)][family][option]
                file, va, ln = b'read.rs', 0x4365e0, 570
            else:
                base = {1186: (0x641fe50, 0x647b140), 1176: (0x641fe68, 0x647b158),
                        1750: (0x6422b68, 0x647de00)}[line][family]
                file, va, ln = b'de.rs', 0x443bc0, line
            assert dyn[base] == (8, 0, va)
            length, row, column = struct.unpack('<QII', read(base+8, 16))
            assert (row, column) == (ln, col)
            assert path.endswith(b'serde_json-1.0.154/src/'+file)
            assert read(va, length).endswith(b'serde_json/src/'+file)
            out.update(file=file.decode(), source_line=line, target_line=row, column=col)
            return base
        dest = {b'FeeTrial': 0x458df0,
                b'internal error: entered unreachable code': (0x5d1dd0, 0x7c1938)[family]}[value]
        assert not pointers and read(dest, len(value)) == value
        return dest

    for row in rows:
        addr = row['start']
        name, = [key for key, va in calls.items() if va == addr]
        unit, symbol = defs[name]
        idx = symbol[2]
        fr = fs.range_of(addr)
        row['unwind'] = frame_check(unit, idx, name, fr, tools, unwind)
        body = bytearray(span(unit, symbol))
        assert len(body) == fr['end']-addr and body.hex() == row['source_hex']
        for (o, k, a, s), field in zip(refs(unit, idx), row['fields'], strict=True):
            assert (o, k, a) == (field['offset'], field['kind'], -4)
            assert body[o:o+4] == bytes(4)
            label = s[0] or unit[0][s[2]]['name']
            assert label == field['label']
            if k == 4:
                key = label.removeprefix('.text.')
                if key in calls:
                    dest = calls[key]
                else:
                    dest, = [pair[family] for t, pair in EXTRA.items() if t in key]
                assert dest == 0x63f0a50 or fs.range_of(dest)['start'] == dest
            elif k == 9:
                (dest, final), = [v for t, v in slots.items() if t in label]
                assert got['address'] <= dest < got['address']+got['size']
                if final is None:
                    assert dyn[dest] == (6, 7, 0) and dynname(7) == label == 'memcpy'
                else:
                    assert dyn[dest] == (8, 0, final)
                field['got_target'] = final
            else:
                assert k == 2
                dest = data_reference(unit, s, addr, idx, field)
            field['symbol_va'] = dest
            struct.pack_into('<i', body, o, dest+a-addr-o)
        raw = bytes.fromhex(row['target_hex'])
        assert body == raw == read(addr, len(body))
        for j in range(8*len(body)):
            bad = body.copy()
            bad[j//8] ^= 1 << (j%8)
            assert bad != raw


def reject_tuple(directory, parse, visitor, rate):
    units = [parse(obj.read_bytes()) for obj in sorted(directory.glob('fee.fee.*.rcgu.o'))]
    defs = {s[0]: (u, s) for u in units for s in u[3] if s[2] and s[4]}
    parent, = [span(*entry) for name, entry in defs.items()
               if '12UserFeeState' in name and 'deserialize_struct' in name]
    assert parent == visitor
    name, = [name for name in defs if 'TupleVisitordddd' in name and 'deserialize_tuple' in name]
    unit, method = defs[name]
    assert span(unit, method).hex() == rate['source_hex']
    actual = [f for f in rate['fields'] if 'method' in f]
    assert len(actual) == 5
    expected, = {s[2] for o, k, a, s in refs(unit, method[2])
                 if k == 2 and o in {f['offset'] for f in actual}}
    (o, k, a, sym), = refs(unit, expected)
    assert (o, k, a) == (24, 1, 0) and 'TupleVisitordddd' in sym[0]
    fmt, impl = defs[sym[0]]
    (o, k, a, literal), = refs(fmt, impl[2])
    assert (o, k, a) == (14, 2, -4)
    message = span(fmt, literal)
    assert message == b'a tuple of size 4' and message.decode() != actual[0]['message']
    print('equal object bodies', len(parent), rate['size'], 'rejected Expected', message,
          'versus', actual[0]['message'])


def corrupt(reader, img, fs, tools, short, long):
    """Change only the evidence view after authentication, leaving ELF bytes intact."""
    read, got, dyn, resolve = tools
    cases = [
        ('a', short, [0x5f3ca7, 0x26a170e, 0x1e3fab4, 0x5cf050, 0x5cf1d8,
                      0x450170, 0x451210, 0x6440668, 0x5fe81b, 0x641ff10, 0x641fe60],
         [0x641fe48, 0x6440670, 0x64df508]),
        ('io-a', long, [0x79ebc0, 0x38db9ae, 0x3fd5355, 0x7bec14, 0x7beb10,
                        0x64767f8, 0x7ba757, 0x647b240, 0x647b150],
         [0x647acd0, 0x6476810, 0x64df508]),
    ]
    count = 0
    for run, record, sites, slots in cases:
        for h in record['helpers']:
            if h['unwind'].get('extra_nops'):
                sites.append(fs.range_of(h['start'])['fde']+24)
            if 'lsda' in h['unwind']:
                sites.append(h['unwind']['lsda_va'])
        for addr in sites+slots:
            def flipped(a, n):
                buf = bytearray(read(a, n))
                if a <= addr < a+n:
                    buf[addr-a] ^= 1
                return bytes(buf)

            changed = dyn.copy()
            if addr in slots:
                k, sym, add = changed[addr]
                changed[addr] = (k, sym, add ^ 1)
            try:
                reader(run, fs, img, (flipped, got, changed, resolve))
            except AssertionError:
                print('support mutation rejected', run, hex(addr))
                count += 1
            else:
                raise ValueError(f'accepted {run} mutation at {addr:#x}')
    assert count == 36
