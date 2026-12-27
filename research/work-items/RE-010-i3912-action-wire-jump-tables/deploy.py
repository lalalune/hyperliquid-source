"""Extract the consecutive UserGenesis and SetPerpAnnotation jump tables in each compiler section."""
import json
from pathlib import Path

from byte_progress import digest, require
from unwind_compare_115 import Object

HERE = Path(__file__).resolve().parent
PACKET = HERE.parent / 'RE-002-node115-deps-wave-deployments'
FILENAME = HERE / 'deploy.json'
SITES = {
    0x216e6a0: [(0x5e26b8, 585), (0x5e26f4, 662), (0x5e2730, 1294)],
    0x2176c40: [(0x5e28f8, 610), (0x5e2934, 687), (0x5e2970, 1281)],
    0x21a3cc0: [(0x5e3824, 598), (0x5e3860, 1238)],
}


def extract(folder, bodies):
    found = {}
    for path in sorted(folder.glob('*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        obj = Object(data)
        for names, sec, start, size in obj.functions():
            if size not in bodies:
                continue
            address, raw, fields = bodies[size]
            if obj.section(sec)[start:start+size] != raw:
                continue
            relocs = obj.relocations(sec)
            sites = SITES[address]
            operands = []
            for _, at in sites:
                kind, index, addend = relocs[start + at]
                _, _, target, value, _ = obj.syms[index]
                require(kind == 2 and obj.section_name(target).startswith('.rodata.'), 'table section')
                operands.append([target, value + addend + 4])
            table, = {index for index, _ in operands}
            grouped = obj.relocations(table)
            content = obj.section(table)
            require(content == bytes(len(content)) and sorted(grouped) == list(range(0, len(content), 4)),
                    'complete unlinked section')
            offsets = []
            for pos in sorted(grouped):
                kind, index, addend = grouped[pos]
                _, _, target, value, _ = obj.syms[index]
                require(kind == 2 and target == sec, 'PC32 back into user')
                offsets.append(value + addend - start)
            require(str(address) not in found, 'duplicate user')
            found[str(address)] = dict(body_sha256=digest(raw), section_bytes=len(content),
                                       bases=[v for _, v in operands], text_addends=offsets)
    require(len(found) == len(SITES), 'missing compiler objects')
    return found


def read(sha, objects, write):
    census = json.loads((PACKET / 'census.json').read_bytes())
    require(census['target_sha256'] == sha, 'deployment digest')
    blob, bodies = (PACKET / 'bodies.bin').read_bytes(), {}
    for row in census['records']:
        a = row['start']
        if a in SITES:
            n, off = row['end'] - a, row['source_offset']
            body = blob[off:off+n]
            require(digest(body) == row['source_body_sha256'] and row['build'] == 'u2', 'deployment body')
            bodies[n] = a, body, row['relocations']
    if objects:
        fresh = extract(objects, bodies)
        if write:
            FILENAME.write_text(json.dumps(fresh, indent=1, sort_keys=True) + '\n')
        require(json.loads(FILENAME.read_bytes()) == fresh, 'different object tables')
    source = json.loads(FILENAME.read_bytes())
    for a, body, fields in bodies.values():
        proof = source[str(a)]
        require(proof['body_sha256'] == digest(body), 'table user')
        offsets = proof['text_addends']
        bases = proof['bases'] + [proof['section_bytes']]
        require(bases[0] == 0 and bases[-1] == len(offsets)*4, 'section bounds')
        for (address, at), lo, hi in zip(SITES[a], bases[:-1], bases[1:], strict=True):
            reloc, = [r for r in fields if r['offset'] == at]
            require(reloc['kind'] == 2 and reloc['addend'] + 4 == lo and hi > lo and lo % 4 == hi % 4 == 0,
                    'PC32 table split')
            # Each subtable has its own base, even when it shares a section with the previous array.
            entries = [offsets[i // 4] - (i - lo) for i in range(lo, hi, 4)]
            yield address, a, at, None, body, fields, entries, str(FILENAME.relative_to(HERE.parents[2]))
