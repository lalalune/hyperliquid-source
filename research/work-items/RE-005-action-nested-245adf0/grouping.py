"""Independent bindings for the residual GroupingSerde fields."""
from io import BytesIO
import struct

from elftools.elf.elffile import ELFFile

from edges import compare, digest, links, require, rust

GROUP = 0x241b6b0
ENTRY = (0x25ac6f0, 0x25afb10)
PANIC = {0x23bd7e0: 550, 0x23cb860: 550, 0x23ccbc0: 324, GROUP: 1247}
ROWS = {r['start']: r for r in links.ARCHIVE if r['start'] in (*ENTRY, *PANIC)}


def location(elf, name, off):
    syms = elf.get_section_by_name('.symtab')
    rels = elf.get_section_by_name('.rela.text.' + name)
    rel, = [r for r in rels.iter_relocations() if r['r_offset'] == off]
    sym = syms.get_symbol(rel['r_info_sym'])
    require(rel['r_addend'] == -4 and rel['r_info_type'] == 2, 'expected PC32')
    data = elf.get_section(sym['st_shndx']).data()
    start = sym['st_value']
    return data[start:start+24].hex()


def extract(dirs):
    result = []
    for directory in dirs[:3]:
        objects, shared = {}, {}
        for obj in sorted(directory.glob(rust.TRIPLE + '/release/deps/*.o')):
            if obj.read_bytes()[:4] == b'\x7fELF':
                funcs, data = rust.read_object(obj)
                objects[obj] = funcs
                shared.update(data)
        for obj, funcs in objects.items():
            elf = None
            for name, body, fields in funcs:
                for a, r in ROWS.items():
                    if rust.short(name) != r['symbol'] or body != links.original(r):
                        continue
                    refs = [shared.get(z[1], z) if z[0] == 'symbol' and f['kind'] == 2 else z
                            for f, z in fields]
                    if [f for f, _ in fields] != r['relocations'] or [
                            [k, rust.short(v) if k == 'symbol' else v] for k, v in refs] != r['refers']:
                        continue
                    if elf is None:
                        raw = obj.read_bytes()
                        sha = digest(raw)
                        elf = ELFFile(BytesIO(raw))
                    symbols = {str(f['offset']): v for (f, _), (k, v) in zip(fields, refs, strict=True)
                               if k == 'symbol'}
                    result.append(dict(start=a, file=obj.name, build=directory.name, sha256=sha,
                                       name=name, symbols=symbols,
                                       location=location(elf, name, PANIC[a]) if a in PANIC else None))
    return result


def predict(image, objects, prior, viable):
    record, body, _ = prior[GROUP]
    rows = objects['grouping']
    require({x['start'] for x in rows} == ROWS.keys(), 'missing group witnesses')
    for a, r in ROWS.items():
        if a != GROUP:
            require(a not in prior and a not in rust.reused(links.ARCHIVE)
                    and r['end'] == image.ends[a] and compare(
                        links.original(r), image.body(a), r['relocations'])['relocation_qualified'],
                    'changed witness')
    # An ordered literal run also occurs outside the pool. Anchor the two
    # middle names using their already placed displacements, never the ends.
    labels = dict((f['offset'], bytes.fromhex(v)) for f, (k, v) in zip(
        ROWS[GROUP]['relocations'], ROWS[GROUP]['refers'], strict=True) if k == 'bytes')
    order = (66, 364, 114, 450)
    require(list(map(labels.get, order)) == [b'na', b'normalTpsl', b'positionTpsl', b'p'], 'enum')
    pool = b''.join(labels[i] for i in order)
    section, = [s for s in image.sections if s['name'] == '.rodata']
    contents = image.at(section['address'], section['size'])
    runs, pos = [], contents.find(pool)
    while pos >= 0:
        runs.append(section['address'] + pos)
        pos = contents.find(pool, pos + 1)
    anchors = {i: GROUP+i+4+struct.unpack_from('<i', body, i)[0] for i in (364, 114)}
    base, = [a for a in runs if a+2 == anchors[364] and a+12 == anchors[114]]
    require(len(runs) > 1 and all(f['offset'] not in anchors for f in record['relocations']), 'anchors')
    fields = {66: base, 450: base+24}
    bindings = []
    for c in objects['calls']:
        if c['start'] != GROUP or c['offset'] != 538:
            continue
        caller, = [x for x in rows if x['start'] == GROUP and x['sha256'] == c['sha256']
                   and x['name'] == c['caller']]
        require(caller['symbols']['538'] == c['callee'], 'itoa symbol')
        peers = [x for x in rows if x['build'] == c['build']
                 and x['file'].split('-')[0] == c['file'].split('-')[0]]
        hits = {x['start'] for x in peers if x['start'] in ENTRY and x['symbols']['80'] == c['callee']}
        witness, = hits
        addr = image.operand(witness, 80)
        for key in c['sources']:
            src = objects['definitions'][key]
            require(src['file'] == c['file'] and src['binding'] == 1, 'expected global definition')
            viable[key] = [h for h in viable[key] if h['start'] == addr]
            require(len(viable[key]) == 1, 'unconfirmed itoa')
        # Same object Location contents and same following panic symbol.
        panic = {x['start'] for x in peers if x['start'] in PANIC and x['start'] != GROUP
                 and x['location'] == caller['location']
                 and x['symbols'][str(PANIC[x['start']]+6)] == caller['symbols']['1253']}
        require(panic, 'no compatible panic record')
        for i in (0, 6):
            dest, = {image.operand(a, PANIC[a]+i) for a in panic}
            require(fields.setdefault(1247+i, dest) == dest, 'panic disagreement')
        raw = image.at(fields[1247], 24)
        require(raw[16:] == bytes.fromhex(caller['location'])[16:], 'line or column changed')
        bindings.append(dict(file=c['file'], entry=witness, itoa=addr, panic=sorted(panic),
                             target_location=raw.hex(), source_location=caller['location']))
    require(len(bindings) == 5, 'missing caller')
    return fields, dict(runs=runs, anchors=anchors, bindings=bindings)
