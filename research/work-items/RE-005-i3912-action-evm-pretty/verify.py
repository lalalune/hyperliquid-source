"""RE-005 #3912. Static, whole-function checks along the three #115 pretty JSON paths."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('evm_text', HERE.parent/'RE-005-i3912-action-evm-json/verify.py')
text = importlib.util.module_from_spec(spec)
spec.loader.exec_module(text)
alt, audit = text.alt, text.audit
from byte_progress import compare, digest, require, summarize

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PATHS = [
    dict(parent=0x2bc95f0, payload=0x29aaed0, tagged=0x260fcc0, key=0x26077c0,
         writer=0x25ce7e0, escape=0x25bf330, reserve=0x231e050),
    dict(parent=0x36aef70, payload=0x44b0f90, tagged=0x471ba50, key=0x4713ba0,
         writer=0x467f1e0, escape=0x46708b0, reserve=0x43bd910),
    dict(parent=0x4d81e00, payload=0x4f08800, tagged=0x5116100, key=0x510d230,
         writer=0x50b45f0, escape=0x50a3510, reserve=0x5963a10),
]
BODIES = dict(payload='332f2a5c19ef3fbf96b128976e5ceee6c7effe1ed3ca8839e4d50b8cee2c5bf6',
              tagged='f79b5a1d2a0f90841c08af4bb2d5ef463e68982c1a34b90cefd5d8d5c1a1af1f',
              key='f2cb02112128aaac84afbf41048c225195682218b7336d0905e34668e69d0530')
SYMBOLS = {
    'payload': '_ZN74_$LT$entry_probe..EvmRawTxAction$u20$as$u20$serde_core..ser..Serialize$GT$9serialize',
    'tagged': '_ZN94_$LT$serde..private..ser..TaggedSerializer$LT$S$GT$$u20$as$u20$serde_core..ser..Serializer$GT$16serialize_struct',
    'key': '_ZN88_$LT$serde_json..ser..Compound$LT$W$C$F$GT$$u20$as$u20$serde_core..ser..SerializeMap$GT$13serialize_key',
    'writer': '_ZN11entry_probe4text',
    'escape': '_ZN10serde_json3ser27format_escaped_str_contents',
    'reserve': '_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle',
}
OVERFLOW = '_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_'
# Slot VA, relative addend and destination FDE length, or a dynamic import.
SLOTS = {
    'memcpy': (0x64df508, None, None),
    '_ZN10serde_json5error5Error6syntax': (0x64e0b08, 0x5c54800, 121),
    '_RNvNtCsgEmfK2I1SDS_4core9panicking5panic': (0x64df730, 0x1680e60, 18),
    OVERFLOW+'add_overflow': (0x64df520, 0x1681da0, 25),
    OVERFLOW+'sub_overflow': (0x64df848, 0x1681e40, 25),
}
LANES = (49, 57, 230, 238)


def location(path, line, col):
    if line < 0 or col < 0:
        raise ValueError('negative location coordinate: %r %r' % (line, col))
    # Preserve the crate, relative source file and coordinates, excluding build roots.
    for crate, suffix in [('serde_json', 'src/ser.rs'), ('serde', 'src/private/ser.rs')]:
        if path.endswith('/'+suffix) and path.split('/'+suffix)[0].split('/')[-1].split('-')[0] == crate:
            return [crate+'/'+suffix, line, col]
    raise ValueError('unrecognized location')


def object_locations(paths, selected):
    """Follow PC32 to Location, then R_X86_64_64 to its path, across CGUs."""
    from elftools.elf.elffile import ELFFile
    from io import BytesIO
    objects = [ELFFile(BytesIO(p.read_bytes())) for p in paths]
    public = {}
    for elf in objects:
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if s.name and s['st_shndx'] != 'SHN_UNDEF' and s['st_info']['bind'] != 'STB_LOCAL':
                public[s.name] = (elf, s)

    def resolve(elf, reloc):
        s = elf.get_section_by_name('.symtab').get_symbol(reloc['r_info_sym'])
        if s['st_shndx'] == 'SHN_UNDEF':
            elf, s = public[s.name]
        return elf, elf.get_section(s['st_shndx']), s['st_value'] + reloc['r_addend']

    out = {}
    for elf in objects:
        for name, offsets in selected.items():
            rels = elf.get_section_by_name('.rela.text.'+name)
            if rels is None:
                continue
            for rel in rels.iter_relocations():
                off = rel['r_offset']
                if off not in offsets:
                    continue
                obj, sec, at = resolve(elf, rel)
                at += 4
                size, line, col = struct.unpack_from('<QII', sec.data(), at+8)
                ptr, = [r for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations()
                        if r['r_offset'] == at]
                require(rel['r_info_type'] == 2 and ptr['r_info_type'] == 1, 'location relocation')
                _, file, pos = resolve(obj, ptr)
                path = file.data()[pos:pos+size].decode()
                out[name, off] = location(path, line, col)
    return out


def build(folder, wanted):
    paths = sorted(folder.glob('entry_probe.entry_probe.*.rcgu.o'))
    found, shared = [], {}
    for path in paths:
        functions, data = alt.read_object(path)
        shared.update(data)
        found.extend(functions)
    selected, result = {}, {}
    for role in ['payload', 'tagged', 'key', 'writer']:
        (name, body, refs), = [r for r in found if alt.short(r[0]) == SYMBOLS[role]]
        record = dict(symbol=alt.short(name), body=body.hex())
        result[role] = record
        if role not in wanted:
            continue
        record.update(fields=[], refers=[])
        selected[name] = []
        for f, (k, value) in refs:
            off = f['offset']
            if f['kind'] == 2 and k == 'symbol':
                k, value = shared[value]
            if k == 'symbol':
                value = alt.short(value)
            elif k == 'data':
                selected[name].append(off)
            else:
                require(k == 'bytes', 'unexpected data')
            record['fields'].append(f)
            record['refers'].append([k, value])
    locs = object_locations(paths, selected)
    for name, offsets in selected.items():
        record, = [r for r in result.values() if r['symbol'] == alt.short(name)]
        for f, ref in zip(record['fields'], record['refers'], strict=True):
            if f['offset'] in offsets:
                ref[1] = locs[name, f['offset']]
    return result


def compiler(folder):
    def run(prefix):
        single = build(folder/(prefix+'-1'), ['tagged'])
        multi = build(folder/(prefix+'-4'), ['payload', 'key'])
        return dict(tagged=single.pop('tagged'), payload=multi.pop('payload'), key=multi.pop('key'),
                    other_one=single, other_four=multi)

    first = run('first')
    require(first == run('second'), 'repeat compilation disagrees')
    first['control'] = build(folder/'control-4', [])['payload']
    return first


def validate(role, record):
    fields = dict(payload='18f50081ae2649140b26be114fa1fb4c953c725d4f30ddd062918ad94453d201',
                  tagged='d0213116d0496b0bd9d8c6eeb8dabcb745e4642bdf14b1d90bc78001fb3c6a75',
                  key='ac8ab50aadc27290093830971f8d786bd2dbc9da568f2b261ca0a4ae6f3e6ee5')
    body = bytes.fromhex(record['body'])
    require(record['symbol'] == SYMBOLS[role] and digest(body) == BODIES[role], 'compiler body')
    meta = json.dumps([record['fields'], record['refers']], sort_keys=True).encode()
    require(digest(meta) == fields[role], 'compiler fields or referents')
    for f in record['fields']:
        require(f['addend'] == -4 and body[f['offset']:f['offset']+4] == bytes(4), 'placed field')
    return body


def dynamic(img):
    def section(name):
        s, = [s for s in img.sections if s['name'] == name]
        return img.at(s['address'], s['size'])

    rels = {}
    for off, info, add in alt.rows(section('.rela.dyn')):
        if info == 8:
            rels[off] = add
        if off == SLOTS['memcpy'][0]:
            name, = struct.unpack_from('<I', section('.dynsym'), (info >> 32)*24)
            require(info & 0xffffffff == 6 and add == 0, 'unexpected import')
            rels[off] = section('.dynstr')[name:].split(b'\0', 1)[0].decode()
    return rels


def data_site(img, rels, start, off, kind, value):
    dest = img.operand(start, off)
    if kind == 'data':
        require(dest in rels, 'location relocation')
        size, line, col = struct.unpack('<QII', img.at(dest+8, 16))
        require(0 < size < 256, 'location length')
        actual = location(img.at(rels[dest], size).decode(), line, col)
        require(actual == value, 'different location')
    else:
        require(kind == 'bytes', 'unexpected PC32')
        literal = bytes.fromhex(value)
        if off in LANES:
            # alt.read_object returns the whole remainder of an anonymous
            # constant pool. PCMPEQB reads only the selected 16-byte vector.
            require(img.at(start+off-4, 3) == b'\x66\x0f\x74', 'expected pcmpeqb')
            literal = literal[:16]
            require(len(literal) == 16, 'SIMD constant size')
        require(img.at(dest, len(literal)) == literal, 'different literal')
        actual = literal.decode()
    return dict(offset=off, address=dest, value=actual)


def symbol_site(img, rels, path, role, field, symbol):
    start = path[role]
    site = audit.site(img, start, PATHS[0][role], field, symbol)
    dest = int(site['copy_callee'], 16)
    if field['kind'] == 4:
        called, = [k for k, s in SYMBOLS.items() if s == symbol.removeprefix('unlikely.')]
        require(img.at(start+field['offset']-1, 1) == b'\xe8' and dest == path[called], 'direct call')
    else:
        addr, add, size = SLOTS[symbol]
        require(field['kind'] == 9 and addr == dest and rels.get(addr) == (add or symbol), 'GOT slot')
        if add:
            require(len(img.body(add)) == size, 'GOT referent')
        site['resolved'] = rels[addr]
    require(site['result'] not in audit.FAIL, 'different callee')
    return site


def check(img, rels, obj, path, role):
    start = path[role]
    target = img.body(start)
    record = obj[role]
    observed = compare(validate(role, record), target, record['fields'])
    require(observed['relocation_qualified'], 'fixed byte mismatch')
    sites, data = [], []
    for f, (k, v) in zip(record['fields'], record['refers'], strict=True):
        if k == 'symbol':
            sites.append(symbol_site(img, rels, path, role, f, v))
        else:
            data.append(data_site(img, rels, start, f['offset'], k, v))
    return dict(role=role, start=start, end=img.ends[start], target_body_sha256=digest(target),
                observed=observed, sites=sites, data=data)


def analyze(img, obj):
    require(digest(img.data) == SHA, 'wrong target')
    rels = dynamic(img)
    rows, context = [], []
    writer = json.loads((text.HERE/'compiler.json').read_bytes())['writer']
    for path in PATHS:
        edge = text.trace(img, path['parent'], path['payload'], path['writer'])
        text.check_writer(img, path['writer'], writer)
        require(img.operand(path['writer'], 75) == path['escape'] and
                img.operand(path['writer'], 163) == path['reserve'], 'writer helpers')
        context.append(dict(path=path, caller=edge, key=check(img, rels, obj, path, 'key')))
        for role in ('payload', 'tagged'):
            rows.append(check(img, rels, obj, path, role))

    # Preserve unequal-extent results separately. Never compare a common prefix.
    other = []
    for group in ['other_one', 'other_four', 'control']:
        for role, r in ({'payload': obj[group]} if group == 'control' else obj[group]).items():
            body = bytes.fromhex(r['body'])
            target_size = len(img.body(PATHS[0][role]))
            require(len(body) != target_size and r['symbol'] == SYMBOLS[role], 'expected mismatch')
            other.append(dict(build=group, role=role, size=len(body), sha256=digest(body),
                              target_size=target_size))
    control = bytes.fromhex(obj['control']['body'])
    require(len(control) == 586 and control[193:198] == bytes.fromhex('4885c00f85'), 'fallible control')
    return dict(target_sha256=SHA, compiler_body_sha256=BODIES, rows=rows, context=context,
                unequal_extents=other, total=summarize([r['observed'] for r in rows]))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.write or args.builds, 'regeneration requires fresh builds')
    obj = compiler(args.builds) if args.builds else json.loads((HERE/'compiler.json').read_bytes())
    result = analyze(audit.Image(alt.NODE.read_bytes()), obj)
    files = {'compiler.json': json.dumps(obj, indent=2), 'comparison.json': json.dumps(result, indent=2),
             'payload.hex': obj['payload']['body'], 'tagged.hex': obj['tagged']['body']}
    for name, contents in files.items():
        if args.write:
            (HERE/name).write_text(contents+'\n')
        require((HERE/name).read_text() == contents+'\n', 'changed '+name)
    print('node115', SHA, 'fresh objects' if args.builds else 'replay')
    for r in result['rows']:
        print(r['role'], hex(r['start']), r['observed']['raw_equal_bytes'],
              r['observed']['equal_non_relocation_bytes'], len(r['sites']), len(r['data']))
    for row in result['unequal_extents']:
        print(row['build'], row['role'], row['size'], 'vs', row['target_size'])
    print(result['total'])


if __name__ == '__main__':
    main()
