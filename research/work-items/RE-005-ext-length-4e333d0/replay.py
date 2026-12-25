"""RE-005 #3912. Check the error helper in the same object build as the visitor."""
from pathlib import Path
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

base = Path('research/work-items/RE-005-ext-reader-4e2f7a0')
c = runpy.run_path(str(base/'census.py'))
J, R, N = c['J'], c['R'], c['N']
compare, digest = c['compare'], c['digest']
VA, ERROR = c['VA'], c['LENGTH']
DESTS = [0x459340, 0x64df6c8, 0x4307bb, 0x64df6e8, 0x649d5d0, 0x47d2d20,
         c['FREE'], c['FREE'], c['RESUME']]
SLOTS = {0x64df6c8: (0x1689420, 'Display3fmt'), 0x64df6e8: (0x141e3a0, 'format_inner'),
         c['FREE']: (0x635de30, '_rjem_sdallocx')}
LITERALS = {0x459340: struct.pack('<Q', 32), 0x4307bb: b'\x08exactly \xc0\x06 bytes\0'}


IO, FREE, RESUME = c['IO'], c['FREE'], c['RESUME']


def place(va, body, fields, destinations, target):
    # Resolve only the certified four-byte ET_REL fields using S + A - P.
    out = bytearray(body)
    for field, dest in zip(fields, destinations, strict=True):
        off = field['offset']
        assert field['width'] == 4 and field['addend'] == -4
        assert out[off:off+4] == bytes(4)
        struct.pack_into('<i', out, off, dest + field['addend'] - (va + off))
    assert out == target
    print('placed', hex(va), len(body), digest(out))


def invalid_length(im, rel, fs, symbol):
    """Follow this monomorphization's own formatters and rmp error constructor."""
    slots = {**SLOTS, 0x64dfa00: (0x167e9d0, 'pad_integral'),
             0x64df480: (0x6355830, '_rjem_malloc'), 0x64df508: ('memcpy', 'memcpy'),
             0x64df498: (0x141e264, 'handle_error')}
    literals = {0x44a7ff: b'\x0finvalid length \xc0\x0b, expected \xc0\0',
                0x46ea12: ''.join(f'{n:02}' for n in range(100)).encode()}
    names = {0x47d2d20: symbol}
    routes = {
        0x47d2d20: [0x64df6c8, 0x57a6f70, 0x44a7ff, 0x4892290],
        0x1689420: [0x46ea12, 0x64dfa00],
        0x57a6f70: [],
        0x4892290: [0x64df6e8, 0x64df480, 0x64df508, 0x64df498],
    }
    result = {}
    for va, destinations in routes.items():
        _, body, refs = fs[names[va]]
        target = im.body(va)
        fields = [m for m, _ in refs]
        stats = compare(body, target, fields)
        assert stats['relocation_qualified']
        for (m, (kind, value)), dest in zip(refs, destinations, strict=True):
            assert im.operand(va, m['offset']) == dest
            if dest in slots:
                address, role = slots[dest]
                assert m['kind'] == 9 and kind == 'symbol' and role in value
                assert rel[dest] == address
                detail = hex(address) if isinstance(address, int) else address
                if address in routes:
                    names[address] = value
            elif dest in literals:
                data = literals[dest]
                assert m['kind'] == 2 and kind == 'bytes'
                assert bytes.fromhex(value) == im.at(dest, len(data)) == data
                detail = value if len(data) < 40 else digest(data)
            else:
                role, typ = {0x57a6f70: ('Display', 2), 0x4892290: ('6custom', 4)}[dest]
                assert m['kind'] == typ and kind == 'symbol' and role in value
                names[dest] = value
                detail = role
            print(hex(va), m['offset'], m['kind'], hex(dest), detail)
        print('format path', hex(va), len(body), stats['raw_equal_bytes'],
              stats['non_relocation_bytes'], digest(body))
        place(va, body, fields, destinations, target)
        c['FIELDS'][va] = destinations
        c['mutations'](im, dict(start=va, relocations=fields), body)
        result[va] = body
    return result


def cross_unit(fs, name):
    definitions = []
    for path in {item[0] for item in fs.values()}:
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            for sym in obj.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                if sym['st_shndx'] == 'SHN_UNDEF':
                    continue
                data = obj.get_section(sym['st_shndx']).data()
                off = sym['st_value']
                definitions.append(data[off:off+sym['st_size']])
    data, = definitions
    return data


def check_extension(im, rel, fs, child):
    # Compare the Expected object shared by the signed-tag and payload errors.
    path, _, edges = fs[child]
    visit, = [v for m, (k, v) in edges if m['offset'] == 170]
    vp, vb, ve = fs[visit]
    assert len(vb) == 115
    expected = set()
    for objpath, name, off, va in [(path, child, 206, 0x6497948), (vp, visit, 36, 0x64b3590)]:
        with objpath.open('rb') as stream:
            obj = ELFFile(stream)
            sym, = [s for m, s in N['operands'](obj, name) if m['offset'] == off]
            sec = obj.get_section(sym['st_shndx'])
            assert sym['st_value'] == 0
            assert sec.data() == im.at(va, 32) == struct.pack('<4Q', 0, 0, 1, 0)
            ptr, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
            assert (ptr['r_info_type'], ptr['r_offset'], ptr['r_addend']) == (1, 24, 0)
            assert rel[va+24] == 0x59427f0
            fmt = obj.get_section_by_name('.symtab').get_symbol(ptr['r_info_sym']).name
            assert 'Expected' in fmt
            expected.add(fmt)
    formatter, = expected
    _, fb, fe = fs[formatter]
    assert len(fb) == 25
    for va, body, refs, targets in [
        (0x58732b0, vb, ve, [0x64b3590, 0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290]),
        (0x59427f0, fb, fe, [0x94517e]),
    ]:
        fields = [m for m, _ in refs]
        stats = compare(body, im.body(va), fields)
        assert stats['relocation_qualified']
        for (m, (k, v)), addr in zip(refs, targets, strict=True):
            assert im.operand(va, m['offset']) == addr
            if addr == 0x64b3590:
                assert k == 'data'
            elif addr in (0x44f07a, 0x94517e):
                value = b'u8' if addr == 0x94517e else b'\x0einvalid type: \xc0\x0b, expected \xc0\0'
                assert k == 'symbol' and cross_unit(fs, v) == im.at(addr, len(value)) == value
                print(hex(addr), value.hex())
            else:
                same, = [s for f, (kind, s) in edges if kind == 'symbol'
                         and im.operand(c['CHILD'], f['offset']) == addr]
                assert k == 'symbol' and v == same
            print('extension field', hex(va), m['offset'], m['kind'], hex(addr))
        print('extension', hex(va), len(body), stats['raw_equal_bytes'],
              stats['non_relocation_bytes'], digest(body))
        place(va, body, fields, targets, im.body(va))
        c['FIELDS'][va] = targets
        c['mutations'](im, dict(start=va, relocations=fields), body)
    return vb, fb


def check_parent(im, rel, fs, visitor):
    va, table = c['PARENT'], 0x7e7b6c
    parent, = [n for n, (_, _, refs) in fs.items() if 'deserialize_newtype_struct' in n
               and any(k == 'symbol' and v == visitor for _, (k, v) in refs)]
    path, body, refs = fs[parent]
    fields = [m for m, _ in refs]
    target = im.body(va)
    assert c['caller'](im)['site'] == va + 527
    stats = compare(body, target, fields)
    assert stats['relocation_qualified']
    print('parent', hex(va), len(body), stats['raw_equal_bytes'],
          stats['non_relocation_bytes'], digest(body), stats['raw_difference_offsets'])
    destinations = [0x4a683a0, 0x6497718, 0x6497718, table, VA]
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        syms = obj.get_section_by_name('.symtab')
        fn, = syms.get_symbol_by_name(parent)
        for (m, (kind, value)), (field, sym), dest in zip(
                refs, N['operands'](obj, parent), destinations, strict=True):
            off = m['offset']
            assert m == field and im.operand(va, off) == dest
            assert m['kind'] == (4 if dest in (0x4a683a0, VA) else 2)
            print('parent field', off, m['kind'], hex(dest))
            if dest == VA:
                assert off == 528 and kind == 'symbol' and value == visitor
            elif dest == 0x4a683a0:
                assert kind == 'symbol' and '9any_inner' in value
                normal = fs[value][1]
                print('normal mismatch', len(normal), len(im.body(dest)), digest(normal))
                assert (len(normal), len(im.body(dest))) == (1983, 2058)
            elif dest == table:
                sec = obj.get_section(sym['st_shndx'])
                assert kind == 'table' and sym['st_value'] == 0 and sec.data() == bytes(72)
                entries = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                for i, (r, offset) in enumerate(zip(entries, value, strict=True)):
                    tgt = syms.get_symbol(r['r_info_sym'])
                    assert tgt['st_shndx'] == fn['st_shndx']
                    assert r['r_info_type'] == 2 and r['r_offset'] == 4*i
                    assert tgt['st_value'] + r['r_addend'] == offset + 4*i
                assert len(value) == 18
                data = struct.pack('<18i', *(va+x-table for x in value))
                assert data == im.at(table, 72)
                print('switch', value, data.hex())
            else:
                sec = obj.get_section(sym['st_shndx'])
                assert kind == 'data' and sym['st_value'] == 0
                assert sec.data() == im.at(dest, 24) == struct.pack('<3Q', 0, 27, 37)
                ptr, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                assert (ptr['r_info_type'], ptr['r_offset'], ptr['r_addend']) == (1, 0, 0)
                text = syms.get_symbol(ptr['r_info_sym'])
                assert text['st_value'] == 0
                assert obj.get_section(text['st_shndx']).data() == im.at(rel[dest], 27) == b'failed to fill whole buffer'
    place(va, body, fields, destinations, target)
    c['FIELDS'][va] = destinations
    c['mutations'](im, dict(start=va, relocations=fields), body)
    return body, normal


def check_reader(im, rel, fs, name, frames):
    path, code, refs = fs[name]
    names = {}
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        for (m, (k, v)), (field, sym), dest in zip(
                refs, N['operands'](obj, name), c['FIELDS'][VA], strict=True):
            assert m == field and im.operand(VA, m['offset']) == dest
            if dest == c['TABLE']:
                assert k == 'table'
                c['check_table'](obj, sym, name, v, im)
                continue
            assert k == 'symbol' and c['ROLES'][dest] in v
            if dest in c['SLOTS']:
                assert rel[dest] == c['SLOTS'][dest]
                if dest == FREE:
                    continue
                dest = rel[dest]
            if dest == RESUME:
                c['resume_slot'](im)
                continue
            assert names.setdefault(dest, v) == v
    place(VA, code, [m for m, _ in refs], c['FIELDS'][VA], im.body(VA))
    nested = c['nested'](im, rel, fs, names)
    assert len(nested) == 12
    bodies = {VA: code}
    for dest, symbol in names.items():
        local, = [n for n in fs if n.removeprefix('unlikely.') == symbol.removeprefix('unlikely.')]
        objpath, body, edges = fs[local]
        fields = [m for m, _ in edges]
        target = im.body(dest)
        assert len(body) == len(target)
        result = compare(body, target, fields)
        assert result['relocation_qualified']
        bodies[dest] = body
        print('local', hex(dest), len(body), result['raw_equal_bytes'],
              result['non_relocation_bytes'], digest(body))
        if dest != IO:
            continue
        assert im.ends[IO] == 0x4e50a91
        assert target[65:67] == bytes.fromhex('ffd0')  # dynamic destructor
        print('io target', digest(target), target.hex())
        print('io differences', result['raw_difference_offsets'])
        for (m, (kind, role)), off in zip(edges, (107, 134, 181, 197, 205), strict=True):
            slot = RESUME if off == 205 else FREE
            assert m == dict(offset=off, width=4, addend=-4, kind=4 if slot == RESUME else 9)
            assert kind == 'symbol' and role == c['ROLES'][slot]
            assert im.operand(IO, off) == slot
            print('io', off, m['kind'], role, hex(slot))
        c['FIELDS'][IO] = [FREE]*4 + [RESUME]
        place(IO, body, fields, c['FIELDS'][IO], target)
        c['mutations'](im, dict(start=IO, relocations=fields), body)
        if frames:
            J['BASE']['unwind'](im, objpath, local, IO)
    return check_parent(im, rel, fs, name), bodies, check_extension(im, rel, fs, names[c["CHILD"]])


def control(root):
    fs, name = c['driver'](root)
    _, reader, edges = fs[name]
    assert reader == (base/'bodies.bin').read_bytes()
    io, = [v for m, (_, v) in edges if m['offset'] == 309]
    _, body, calls = fs[io]
    assert len(body) == 173
    symbol, = [s for m, (k, s) in calls if k == 'symbol' and m['offset'] == 145]
    assert 'boxed..Box' in symbol and '4drop' in symbol
    print('default cold inlining', len(body), digest(body), '+145', R.short(symbol))


def check(im, rel, root, frames):
    fs, name = c['driver'](root)
    path, code, refs = fs[name]
    masks = [m for m, _ in refs]
    assert code == (base/'bodies.bin').read_bytes()
    c['mutations'](im, dict(start=VA, relocations=masks), code)
    helpers = [v.removeprefix('unlikely.') for m, (k, v) in refs if m['offset'] in (225, 357)]
    assert len(helpers) == 2 and helpers[0] == helpers[1] and '9visit_seq6length' in helpers[0]
    helper = helpers[0]
    objpath, body, operands = fs[helper]
    target = im.body(ERROR)
    assert len(target) == len(body) == 168
    fields = [m for m, _ in operands]
    stats = compare(body, target, fields)
    assert stats['relocation_qualified'] and stats['non_relocation_bytes'] == 132
    print('visitor', hex(VA), digest(code), 'length', hex(ERROR), digest(body))
    print('raw', stats['raw_equal_bytes'], 'fixed', stats['non_relocation_bytes'],
          'differences', stats['raw_difference_offsets'])
    linked = {}
    with objpath.open('rb') as stream:
        obj = ELFFile(stream)
        for (m, (kind, value)), (field, sym), dest in zip(
                operands, N['operands'](obj, helper), DESTS, strict=True):
            off = m['offset']
            typ = 9 if dest in SLOTS else 4 if dest in (0x47d2d20, c['RESUME']) else 2
            assert m == field == dict(offset=off, width=4, addend=-4, kind=typ)
            assert im.operand(ERROR, off) == dest
            if dest in SLOTS:
                ptr, role = SLOTS[dest]
                assert kind == 'symbol' and role in value and rel[dest] == ptr
                detail = [role, hex(ptr)]
            elif dest in LITERALS:
                data = LITERALS[dest]
                assert kind == 'bytes' and bytes.fromhex(value) == im.at(dest, len(data)) == data
                detail = data.hex()
            elif dest == 0x649d5d0:
                sec = obj.get_section(sym['st_shndx'])
                assert sym['st_value'] == 0 and kind == 'data'
                assert sec.data() == im.at(dest, 32) == struct.pack('<4Q', 0, 16, 8, 0)
                ptr, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                assert (ptr['r_info_type'], ptr['r_offset'], ptr['r_addend']) == (1, 24, 0)
                fmt = obj.get_section_by_name('.symtab').get_symbol(ptr['r_info_sym']).name
                assert 'str$u20$as$u20$serde_core..de..Expected' in fmt and rel[dest+24] == 0x5c4f180
                linked[0x5c4f180] = fmt
                detail = [R.short(fmt), hex(rel[dest+24])]
            elif dest == 0x47d2d20:
                assert kind == 'symbol' and 'Error14invalid_length' in value
                linked[dest] = value
                detail = R.short(value)
            else:
                assert kind == 'symbol' and value == '_Unwind_Resume'
                detail = [value, hex(c['resume_slot'](im))]
            print(off, typ, hex(dest), detail)

    place(ERROR, body, fields, DESTS, target)

    def accepted(data):
        return (len(data) == len(body) and compare(body, data, fields)['relocation_qualified']
                and all(ERROR+m['offset']+4+struct.unpack_from('<i', data, m['offset'])[0] == d
                        for m, d in zip(fields, DESTS, strict=True)))

    assert accepted(target) and not accepted(target[:-1]) and not accepted(target+b'\0')
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        assert not accepted(bad)
    for dest, symbol in linked.items():
        _, child, edges = fs[symbol]
        result = compare(child, im.body(dest), [m for m, _ in edges])
        assert result['relocation_qualified']
        print('child', hex(dest), len(child), result['raw_equal_bytes'], result['non_relocation_bytes'])
    if frames:
        J['BASE']['unwind'](im, path, name, VA)
        J['BASE']['unwind'](im, objpath, helper, ERROR)
    formatted = invalid_length(im, rel, fs, linked[0x47d2d20])
    return check_reader(im, rel, fs, name, frames), fields, formatted


if __name__ == '__main__':
    c['require'](__debug__, 'requires assertions')
    first, repeat, default = map(Path, sys.argv[1:])
    assert len({p.resolve() for p in (first, repeat, default)}) == 3
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    control(default)
    assert check(im, rel, first, True) == check(im, rel, repeat, False)
    print('Two builds agree. Ten bodies reject +/-1 length and a bit flip at every byte.')
