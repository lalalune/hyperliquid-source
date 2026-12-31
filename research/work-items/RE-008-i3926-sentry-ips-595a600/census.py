"""#3926. Bind the nested SentryIps reader to its ValidatorConfig caller and IPv4 visitor."""
import argparse
from io import BytesIO
from elftools.elf.elffile import ELFFile
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parent/'RE-008-i3926-heartbeat-pair-5a71d90/census.py'))
uw, require, compare, digest = (base[k] for k in ('uw', 'require', 'compare', 'digest'))
WINDOW_PREFIX = 'node115-re008-sentry-ips-'
BUILD, CALLER, VECTOR, CUSTOM = 0x595a600, 0x4951b60, 0x4ba7a80, 0x4891b10
TEXT, FREE = 0x937be8, 0x64df4a0
MESSAGE = b'SentryIps can only have at most 2 IPs'


def functions(path):
    wanted = {CALLER: ('ValidatorConfig', 7524), BUILD: ('SentryIps', 161),
              VECTOR: ('Ipv4Addr', 2008), CUSTOM: ('6customRe', 122), 0x595a500: ('SentryIps', 159),
              0x4892290: ('6customNtNt', 154), 0x5c4f380: ('10Unexpected', 705)}
    result = {}
    for file in sorted((path/'x86_64-unknown-linux-gnu/release/deps').glob('*.rcgu.o.rcgu.o')):
        data = file.read_bytes()
        if not any(key.encode() in data for key, _ in wanted.values()):
            continue
        obj = uw.Object(data)
        selected = {}
        for names, sec, pos, size in obj.functions():
            for va, (key, length) in wanted.items():
                for name in names:
                    if size == length and key in name:
                        selected[name] = va, sec, pos
        if not selected:
            continue
        for name, raw, fields in base['read_object'](file)[0]:
            if name in selected:
                va, sec, pos = selected[name]
                require(va not in result, 'duplicate candidate')
                result[va] = name, raw, fields, obj.frame(sec, pos)
    require(result.keys() == wanted.keys(), 'incomplete build')
    return result


def check_custom(node, im, fields):
    elf = ELFFile(BytesIO(node.data))
    slot, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == 0x64df508]
    require(slot['r_info_type'] == 6 and slot['r_addend'] == 0 and
            elf.get_section_by_name('.dynsym').get_symbol(slot['r_info_sym']).name == 'memcpy', 'GLOB_DAT')
    require(node.slots[0x64df498] == '0x141e264' and node.slots[0x64df480] == '0x6355830', 'allocation')
    for (field, ref), dest, role in zip(fields, [0x64df498, 0x64df480, 0x64df508, 0x64df498],
                                       ['handle_error', '_rjem_malloc', 'memcpy', 'handle_error'], strict=True):
        off = field['offset']
        require(ref[0] == 'symbol' and role in ref[1] and field['kind'] == 9 and
                field['addend'] == -4 and im.operand(CUSTOM, off) == dest, role)
        print(hex(CUSTOM), off, ref[1], hex(dest), node.slots.get(dest, 'memcpy'))


SCALAR = 0x595a500
VISITOR, DISPLAY = 0x5941d10, 0x57a6f70
VTABLE, FORMAT = 0x64b2490, 0x44f07a


def check_scalar(path, node, im):
    require(im.ends[0x480e170] == 0x480e41e and im.at(0x480e3a8, 11) ==
            bytes.fromhex('410fb63424488d7c2420e8') and im.operand(0x480e170, 0x243) == SCALAR,
            'scalar caller')
    print('0x480e3b2', hex(SCALAR))
    funcs = {}
    objects = {}
    for file in sorted((path/'scalar').glob('u8bin.u8bin*.rcgu.o')):
        obj = uw.Object(file.read_bytes())
        by_name = {n: (s, p) for names, s, p, _ in obj.functions() for n in names}
        for name, body, fields in base['read_object'](file)[0]:
            if name in by_name:
                funcs[name] = body, fields, obj.frame(*by_name[name])
                objects[name] = ELFFile(BytesIO(file.read_bytes()))
    name, = [n for n in funcs if '9SentryIps' in n and '14U8Deserializer' in n]
    visitor, = [n for n in funcs if '10VecVisitor' in n and '8Ipv4Addr' in n and '8Expected' in n]
    display, = [n for n in funcs if '8Expected' in n and '7Display3fmt' in n]
    raw, fields, frame = funcs[name]
    require(len(raw) == 251 and len(fields) == 8 and len(im.body(SCALAR)) == 251, 'scalar extent')
    obj = objects[name]
    rels = obj.get_section_by_name('.rela.text.unlikely.' + name)
    slot, = [r for r in rels.iter_relocations() if r['r_offset'] == 37]
    def target(elf, section, rel):
        return elf.get_section(section['sh_link']).get_symbol(rel['r_info_sym'])
    table = obj.get_section(target(obj, rels, slot)['st_shndx'])
    require(table.name.startswith('.data.rel.ro.') and
            table.data() == im.at(VTABLE, 32) == struct.pack('<QQQQ', 0, 0, 1, 0), 'vtable')
    refs = obj.get_section_by_name('.rela' + table.name)
    method, = refs.iter_relocations()
    require(method['r_offset'] == 24 and method['r_info_type'] == 1 and method['r_addend'] == 0
            and obj.get_section(target(obj, refs, method)['st_shndx']).name == '.text.' + visitor
            and node.slots[VTABLE+24] == hex(VISITOR), 'Expected::fmt')
    print('vtable', hex(VTABLE), table.data().hex(), hex(VISITOR), visitor)
    for va, sym in [(VISITOR, visitor), (DISPLAY, display)]:
        helper, info, unwind = funcs[sym]
        require(not uw.differences(unwind, node.frame(va)), 'helper frame')
        if va == VISITOR:
            require(info == [(dict(offset=14, width=4, kind=2, addend=-4),
                             ('bytes', b'a sequence'.hex()))] and im.at(0x937cd5, 10) == b'a sequence'
                    and im.operand(VISITOR, 14) == 0x937cd5, 'expecting')
        else:
            require(not info, 'display')
        score = compare(helper, im.body(va), [r for r, _ in info])
        require(score['relocation_qualified'], sym)
        print(hex(va), sym, digest(helper), digest(im.body(va)), score)
    args, = [n for n in funcs if '6custom' in n and '9Arguments' in n]
    text, = [n for n in funcs if '6customRe' in n]
    for sym, va in [(args, 0x4892290), (text, CUSTOM)]:
        print('scalar build helper extent', sym, len(funcs[sym][0]), hex(va), len(im.body(va)))
    symbol = fields[3][1][1]
    owner = objects[args]
    literal, = owner.get_section_by_name('.symtab').get_symbol_by_name(symbol)
    start = literal['st_value']
    data = owner.get_section(literal['st_shndx']).data()[start:start+literal['st_size']]
    require(data == im.at(FORMAT, 30) == b'\x0einvalid type: \xc0\x0b, expected \xc0\0', 'format')
    print('format', hex(FORMAT), data.hex())
    require(node.slots[0x64dfed0] == '0x5c4f380' and '10Unexpected' in fields[1][1][1]
            and '7Display3fmt' in fields[1][1][1], 'Unexpected')
    edges = [(37, 2, VTABLE, ('data', None)), (59, 9, 0x64dfed0, ('symbol', fields[1][1][1])),
             (81, 2, DISPLAY, ('symbol', display)), (93, 2, FORMAT, ('symbol', symbol)),
             (108, 4, 0x4892290, ('symbol', args)), (201, 2, TEXT, ('bytes', MESSAGE.hex())),
             (224, 9, FREE, ('symbol', '_rjem_sdallocx')), (245, 4, CUSTOM, ('symbol', text))]
    placed = bytearray(raw)
    targets = {}
    for (r, ref), (off, kind, dest, expected) in zip(fields, edges, strict=True):
        require(r == dict(offset=off, width=4, kind=kind, addend=-4) and ref == expected, ref)
        require(im.operand(SCALAR, off) == dest and raw[off:off+4] == bytes(4), 'scalar field')
        struct.pack_into('<i', placed, off, dest-SCALAR-off-4)
        targets.update({k: (off, dest) for k in range(off, off+4)})
        print(hex(SCALAR), off, kind, hex(dest), ref)
    require(placed == im.body(SCALAR) and not uw.differences(frame, node.frame(SCALAR)), 'scalar placement')
    rels = [r for r, _ in fields]
    score = compare(raw, placed, rels)
    require(score['relocation_qualified'], name)
    print(hex(SCALAR), name, digest(raw), digest(placed), score)
    print('unwind', digest(frame['cie']), frame['cfa'].hex(), frame['lsda'], frame['sites'])
    for i in range(len(raw)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(compare(raw, bad, rels)['relocation_qualified'] == (i in targets), i)
        if i in targets:
            off, dest = targets[i]
            require(base['destination'](bad, SCALAR, off) != dest, off)
    print('rejected', len(raw), 'single bit changes')
    return raw, dict(start=SCALAR, end=im.ends[SCALAR], source_offset=161, symbol=name,
                     source_body_sha256=digest(raw), target_body_sha256=digest(placed),
                     comparison=score, relocations=rels, sites=frame['sites'],
                     destinations=[e[2] for e in edges])


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('#115', base['SHA'])
    functions_by_va = functions(path)
    check_custom(node, im, functions_by_va[CUSTOM][2])
    for va, key in [(0x4892290, '9Arguments'), (0x5c4f380, '7Display3fmt')]:
        sym, raw, fields, frame = functions_by_va[va]
        require(key in sym and not uw.differences(frame, node.frame(va)), 'format helper')
        score = compare(raw, im.body(va), [r for r, _ in fields])
        require(score['relocation_qualified'], sym)
        print('full state helper', hex(va), sym, digest(raw), digest(im.body(va)), score)
    records = []
    for va in [BUILD, CALLER, VECTOR, CUSTOM]:
        name, raw, fields, frame = functions_by_va[va]
        target = im.body(va)
        expected = node.frame(va)
        require(not uw.differences(frame, expected), 'object unwind')
        rels = [r for r, _ in fields]
        score = compare(raw, target, rels)
        require(score['relocation_qualified'], name)
        print(hex(va), hex(im.ends[va]), name, digest(raw), digest(target), score)
        print('unwind', digest(frame['cie']), frame['cfa'].hex(), frame['lsda'] and frame['lsda'].hex(),
              frame['sites'])
        records.append(dict(start=va, end=im.ends[va], symbol=name, source_body_sha256=digest(raw),
                            target_body_sha256=digest(target), comparison=score, relocations=rels,
                            sites=frame['sites']))
    name, body, fields, _ = functions_by_va[BUILD]
    require('ReadRefReader' in name and '9any_inner' in functions_by_va[VECTOR][0] and
            '10VecVisitor' in functions_by_va[VECTOR][0], 'reader types')
    caller = functions_by_va[CALLER]
    call, = [(r, ref) for r, ref in caller[2] if r['offset'] == 4307]
    require(call == (dict(offset=4307, width=4, kind=4, addend=-4), ('symbol', name))
            and im.at(0x4952c32, 1) == b'\xe8' and im.operand(CALLER, 4307) == BUILD, 'caller')
    print('0x4952c32', name, hex(BUILD))
    require(node.slots[FREE] == '0x635de30' and im.at(TEXT, len(MESSAGE)) == MESSAGE, 'data')
    edges = [(18, 4, VECTOR, ('symbol', functions_by_va[VECTOR][0])),
             (111, 2, TEXT, ('bytes', MESSAGE.hex())),
             (134, 9, FREE, ('symbol', '_rjem_sdallocx')),
             (155, 4, CUSTOM, ('symbol', functions_by_va[CUSTOM][0]))]
    placed = bytearray(body)
    masked = {}
    for (r, ref), (off, kind, dest, expected) in zip(fields, edges, strict=True):
        require(r == dict(offset=off, width=4, kind=kind, addend=-4) and ref == expected, ref)
        require(im.operand(BUILD, off) == dest and body[off:off+4] == bytes(4), 'operand')
        struct.pack_into('<i', placed, off, dest-BUILD-off-4)
        masked.update({k:(off, dest) for k in range(off, off+4)})
        print(hex(BUILD), off, kind, hex(dest), ref)
    require(placed == im.body(BUILD), 'placement')
    records[0]["source_offset"] = 0
    records[0]['destinations'] = [e[2] for e in edges]
    rels = records[0]['relocations']
    for i in range(len(body)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(compare(body, bad, rels)['relocation_qualified'] == (i in masked), i)
        if i in masked:
            off, dest = masked[i]
            require(base['destination'](bad, BUILD, off) != dest, off)
    for bad in [body[:-1], body+b'\0']:
        try:
            compare(bad, im.body(BUILD), rels)
        except ValueError:
            continue
        raise ValueError('extent')
    print('rejected', len(body), 'single bit changes and both extent mutations')
    old = im.body(0x2cb1e00)
    require(len(old) == len(body) and old[103:108] != body[103:108], 'distinct instruction order')
    require(body[103:108] == old[110:115] and body[108:111] == old[103:106], 'argument order')
    require(im.at(BUILD+44, 6) == bytes.fromhex('4883fa037335'), 'unsigned length guard')
    print('batch 32 control', digest(old), old[103:115].hex(), body[103:115].hex())
    other, short, calls, _ = functions_by_va[0x595a500]
    require('U8Deserializer' in other and 'visit_u8' in calls[0][1][1]
            and len(im.body(0x595a500)) == 251 and im.operand(0x595a500, 201) == TEXT, 'U8 control')
    print('unmatched 0x595a500', other, len(short), digest(short), 251, digest(im.body(0x595a500)))
    scalar, row = check_scalar(path, node, im)
    records.append(row)
    return body + scalar, dict(target_sha256=base['SHA'], records=records)


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row = records[0]
    require(row['start'] == BUILD and row['end'] == BUILD+161 and row['comparison']['relocation_qualified']
            and row['source_offset'] == 0, 'sentry IPs')
    window = dict(id=WINDOW_PREFIX+format(BUILD, 'x'), component='consensus', target='node115',
                  label='ValidatorConfig SentryIps MessagePack reader (0x595a600)', start=BUILD, end=BUILD+161,
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                  source=dict(path=body, encoding='binary', offset=0, body_sha256=row["source_body_sha256"]),
                  boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    other = records[4]
    require(other['start'] == SCALAR and other['end'] == SCALAR+251 and other['source_offset'] == 161
            and other['comparison']['relocation_qualified'], 'scalar')
    scalar = dict(window, id=WINDOW_PREFIX+format(SCALAR, 'x'), label='SentryIps U8Deserializer (0x595a500)',
                  start=SCALAR, end=SCALAR+251, target_body_sha256=other['target_body_sha256'],
                  source=dict(window['source'], offset=161, body_sha256=other['source_body_sha256']),
                  relocations=dict(path=report, pointer=['records', 4, 'relocations']))
    return dict(windows=[window, scalar], evidence_sha256={body: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
