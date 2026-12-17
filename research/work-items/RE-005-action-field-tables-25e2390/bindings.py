"""Disambiguate the Marker twins and the hex GOT slot from other wide callers."""
from io import BytesIO
from elftools.elf.elffile import ELFFile

from edges import compare, digest, links, require, rust

MARKER = 'Marker5to_u8'
HEX = '10to_hex_raw'
SITES = {MARKER: [(0x25e2390, 213), (0x25e2390, 427)], HEX: [(0x25e2880, 247)]}
ROWS = {r['start']: r for r in links.ARCHIVE
        if 0x1400000 <= r['start'] < 0x2624460 and
        any(k == 'symbol' and any(s in v for s in SITES) for k, v in r['refers'])}
for a in rust.reused(links.ARCHIVE):
    ROWS.pop(a, None)


def extract(directory):
    release = directory / rust.TRIPLE / 'release'
    files = sorted((release / 'deps').glob('wide-*.wide.*-cgu.*.rcgu.o'))
    require(directory.name == 'INLINE4' and len(files) == 4 and
            len({p.name.split('-cgu.')[0] for p in files}) == 1, 'expected four wide CGUs')
    shared, units, evidence = {}, {}, {}
    for p in files:
        units[p], data = rust.read_object(p)
        shared.update(data)
    for p, funcs in units.items():
        raw = p.read_bytes()
        table = ELFFile(BytesIO(raw)).get_section_by_name('.symtab')
        refs = []
        for name, body, fields in funcs:
            for a, row in ROWS.items():
                if rust.short(name) != row['symbol'] or body != links.original(row):
                    continue
                resolved = [shared.get(v, (k, v)) if k == 'symbol' and f['kind'] == 2 else (k, v)
                            for f, (k, v) in fields]
                if [f for f, _ in fields] != row['relocations'] or [
                        [k, rust.short(v) if k == 'symbol' else v] for k, v in resolved] != row['refers']:
                    continue
                for f, (kind, value) in fields:
                    if kind != 'symbol' or not any(s in value for s in SITES):
                        continue
                    sym, = table.get_symbol_by_name(value)
                    require(sym['st_info']['bind'] == 'STB_GLOBAL', 'local binding')
                    refs.append(dict(start=a, caller=name, symbol=value, field=f))
        evidence[p.name] = dict(sha256=digest(raw), refs=refs)
    binary = (release / 'wide').read_bytes()
    elf = ELFFile(BytesIO(binary))
    table = elf.get_section_by_name('.symtab')
    definitions = {}
    for symbol in sorted({r['symbol'] for unit in evidence.values() for r in unit['refs']}):
        s, = table.get_symbol_by_name(symbol)
        section = elf.get_section(s['st_shndx'])
        require(s['st_info']['type'] == 'STT_FUNC' and section.name == '.text', 'missing definition')
        pos = s['st_value'] - section['sh_addr']
        definitions[symbol] = dict(va=s['st_value'], binding=s['st_info']['bind'],
                                   body=section.data()[pos:pos+s['st_size']].hex())
    return dict(target_sha256=rust.SHA, wide_sha256=digest(binary), units=evidence, definitions=definitions)


def predict(image, objects, held, relative):
    require(objects['target_sha256'] == rust.SHA, 'object target')
    results, locations = {}, {}
    for key, wanted in SITES.items():
        refs = [r for unit in objects['units'].values() for r in unit['refs'] if key in r['symbol']]
        symbol, = {r['symbol'] for r in refs}
        compiled = bytes.fromhex(objects['definitions'][symbol]['body'])
        callers, peers = set(), set()
        for ref in refs:
            a, f = ref['start'], ref['field']
            row = ROWS[a]
            off = f['offset']
            require(rust.short(ref['caller']) == row['symbol'] and
                    row['refers'][row['relocations'].index(f)] == ['symbol', rust.short(symbol)]
                    and f['kind'] == (4 if key == MARKER else 9), 'wrong reference')
            if a in held:
                callers.add((a, off))
                continue
            require(image.ends[a] == row['end'] and compare(
                links.original(row), image.body(a), row['relocations'])['relocation_qualified']
                and all(rust.refers(image, a, x['offset'], z) is not False
                        for x, z in zip(row['relocations'], row['refers'], strict=True)), 'bad peer')
            peers.add((a, off, image.operand(a, off)))
        require(callers == set(wanted) and len({a for a, _, _ in peers}) >= 2, 'insufficient evidence')
        dest, = {d for _, _, d in peers}
        info = dict(symbol=symbol, compiled_bytes=len(compiled), peers=sorted(peers), prediction=dest)
        if key == MARKER:
            twins = sorted(a for a, end in image.ends.items() if 0x1400000 <= a < 0x2624460
                           and a not in held and end-a == len(compiled) and image.body(a) == compiled)
            require(len(twins) == 2 and dest in twins and len(compiled) == 78, 'marker candidates')
            info.update(raw_matches=twins)
        else:
            got, = [s for s in image.sections if s['name'] == '.got']
            require(got['address'] <= dest <= got['address']+got['size']-8 and dest % 8 == 0,
                    'not GOT')
            # Only the slot is predicted. The helper itself is outside this lane.
            pointee = relative[dest]
            require(objects['definitions'][symbol]['binding'] == 'STB_GLOBAL', 'hex binding')
            require(image.ends[pointee]-pointee != len(compiled), 'revisit hex gap')
            info.update(relative_addend=pointee, target_extent=image.ends[pointee]-pointee)
        results[key] = info
        locations.update(dict.fromkeys(wanted, dest))
    return locations, results
