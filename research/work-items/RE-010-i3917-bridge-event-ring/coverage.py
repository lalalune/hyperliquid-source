"""Check the registered tracker dependencies against the two independent rebuild packets."""
import json

from rebuild import ENTRIES, HERE, ROOT, RING, digest, load_registry, require, v, validate

ALLOC = (RING, 0x3dce8f0, 0x393d320, 0x3895fa0, 0x3da55b0, 0x3db8c30, 0x3dbb6b0, 0x3dc7f10)
CORE = (0x38f5ef0, 0x4531f20, 0x4531700)


def main():
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(node) == v.SHA, 'wrong node')
    sections = v.sections(node)
    ends = {f['start']: f['end'] for f in v.eh_frame_records(node, sections)[1]}
    registry = load_registry(ROOT)
    windows = [w for w in registry['windows'] if w['target'] == 'node115']
    all_rows, layouts = {}, {}
    totals = [0, 0, 0, 0]
    for packet in [ENTRIES, HERE]:
        data = (packet/'bodies.bin').read_bytes()
        doc = json.loads((packet/'records.json').read_bytes())
        require(doc['target_sha256'] == v.SHA, 'packet target')
        for file in ('records.json', 'bodies.bin'):
            path = packet/file
            require(registry['evidence_sha256'][str(path.relative_to(ROOT))] == digest(path.read_bytes()),
                    'registry pin')
        for key, row in doc['functions'].items():
            a = int(key, 16)
            n = ends[a]-a
            require(a == row['start'] and row['end'] == ends[a], 'FDE')
            source = data[row['offset']:row['offset']+n]
            target = v.read(node, sections, a, n)
            fields = row['relocations']
            result = validate(source, target, row['probe'], a, fields)
            require(result == row['comparison'], 'comparison drift')
            layout = bytearray(target)
            for f in fields:
                i = f['offset']
                layout[i:i+4] = bytes(4)
            layouts[a] = bytes(layout)
            all_rows[a] = row
            if a not in ALLOC + CORE:
                continue
            w, = [w for w in windows if w['start'] < ends[a] and w['end'] > a]
            require(w['start'] == a and w['end'] == ends[a] and w['component'] == 'foundation'
                    and w['dependency'] == ('rust-alloc' if a in ALLOC else 'rust-core'), 'attribution')
            ref = str((packet/'records.json').relative_to(ROOT))
            require(w['evidence'] == ref and w['relocations'] == dict(path=ref, pointer=['functions', key, 'relocations'])
                    and w['target_body_sha256'] == digest(target) and w['source']['body_sha256'] == digest(source)
                    and w['source']['offset'] == row['offset'] and w['source']['length'] == n
                    and w['source']['path'] == str((packet/'bodies.bin').relative_to(ROOT)), 'registry source')
            values = [n, result['raw_equal_bytes'], result['equal_non_relocation_bytes'], len(fields)]
            print(key, w['dependency'], *values)
            totals = [x+y for x, y in zip(totals, values)]
    for a, b in [(0x4531700, 0x3d8adb0), (0x3dc7f10, 0x3dd7f00)]:
        require(layouts[a] == layouts[b] and [f['target_va'] for f in all_rows[a]['relocations']]
                == [f['target_va'] for f in all_rows[b]['relocations']], 'twin control')
    require(len({layouts[a] for a in ALLOC+CORE}) == 11, 'repeated layout')
    require(totals == [6232, 5857, 5824, 102], 'totals')
    print('11 distinct dependency layouts, bytes, raw equal, unmasked equal, fields', *totals)


if __name__ == '__main__':
    main()
