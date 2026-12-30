"""Check the JSON custom error drop and the nested tag-352 cleanup."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path.cwd().resolve()
PACKETS = ROOT / 'research/work-items'
HERE = Path(__file__).resolve().parent
PARENT = PACKETS / 'RE-005-i3912-twap-custom'
spec = importlib.util.spec_from_file_location('twap_custom', PARENT / 'check.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
R, require = C.R, C.require
OUTER, INNER, IO, NESTED = 0x2df6730, 0x2dfd080, 0x2df7230, 0x2dffc10
TYPES = {
    OUTER: ('model..Error', 488, 0x2e325b0),
    INNER: ('model..Inner', 388, OUTER),
    IO: ('std..io..error..Error', 209, OUTER),
    NESTED: ('model..tm..T', 226, INNER),
}
TABLES = {0x615708: (156, -4), 0x615978: (26, 620), 0x6159e0: (7, 724), 0x615d94: (36, -4)}


def collect(image, directory):
    selected, frames = {}, {}
    for path in sorted((directory / 'drops').glob('node115_error_drop*.node115_error_drop.*.o')):
        for name, x, fields in R.read_object(path)[0]:
            for a, (kind, size, parent) in TYPES.items():
                if 'drop_in_place$LT$' + kind + '$GT$' not in name:
                    continue
                require(a not in selected and len(x) == size, 'duplicate or wrong extent')
                adjusted = []
                for r, (key, value) in fields:
                    if key == 'table':
                        dst = image.operand(a, r['offset'])
                        count, addend = TABLES[dst]
                        # read_object returns the entire suffix of the shared rodata section.
                        require(r['addend'] == addend and len(value) in (189, 33, 7, 36), 'table bounds')
                        value = value[:count]
                    adjusted.append((r, (key, value)))
                selected[a] = ((name, x, adjusted), parent)
                frames[a] = C.P.cfi(path, a, size)
    require(selected.keys() == TYPES.keys(), 'missing drop')
    rows, data = R.records(image, selected, b'')
    details = []
    for row in rows:
        a = row['start']
        x = selected[a][0][1]
        details.append(dict(cfi=frames[a], target=R.digest(image.body(a)),
                            comparison=R.compare(x, image.body(a), row['relocations']),
                            destinations=[image.operand(a, r['offset']) for r in row['relocations']]))
    doc = dict(R.pack(rows), details=details)
    neg, _ = C.collect(image, directory)
    require(neg == json.loads((PARENT / 'comparison.json').read_bytes()), '842-byte control')
    return doc, data


def check(image, doc, data):
    require(doc['target_sha256'] == R.SHA, 'identity')
    rows = R.unpack(doc)
    by_addr = {r['start']: r for r in rows}
    require(len(rows) == 4 and by_addr.keys() == TYPES.keys(), 'extents')
    # Include the custom constructor and TWAP caller to verify the two symbol links.
    chain = list(rows)
    for packet in (PARENT, C.PEER):
        parents = R.unpack(json.loads((packet / 'comparison.json').read_bytes()))
        chain.extend(dict(r, source_offset=r['source_offset'] + len(data)) for r in parents)
        data += (packet / 'bodies.bin').read_bytes()
    print(R.SHA, 'including callers and uncredited children', R.measure(image, chain, data))
    calls, tables = [], set()
    for r, info in zip(rows, doc['details'], strict=True):
        a, rels = r['start'], r['relocations']
        name, length, parent = TYPES[a]
        require(name in r['symbol'] and r['basis'] == parent, 'type or caller')
        x = data[r['source_offset']:r['source_offset'] + length]
        target = image.body(a)
        require(len(target) == length and info['target'] == R.digest(target)
                and R.compare(x, target, rels) == info['comparison'], 'comparison')
        for field, ref, dst in zip(rels, r['refers'], info['destinations'], strict=True):
            off, kind = field['offset'], field['kind']
            require(image.operand(a, off) == dst and field['width'] == 4, 'destination')
            if kind == 2:
                require(dst not in tables and ref[0] == 'table' and
                        TABLES[dst] == (len(ref[1]), field['addend']), 'table span')
                tables.add(dst)
                require(R.refers(image, a, off, ref), 'table values')
                for index in (0, -1):
                    bad = ref[1].copy()
                    bad[index] ^= 1
                    require(not R.refers(image, a, off, ('table', bad)), 'table mutation')
            elif kind == 9:
                require(field['addend'] == -4 and dst == 0x64df4a0 and image.pointers[dst] == 0x635de30
                        and ref == ['symbol', '_rjem_sdallocx'], 'deallocation')
            else:
                require(kind == 4 and field['addend'] == -4 and ref[0] == 'symbol', 'direct field')
                if dst == 0x63f0a50:
                    require(ref[1] == '_Unwind_Resume', 'unwind')
                else:
                    require(ref[1] == by_addr[dst]['symbol'], 'callee')
                    calls.append((a, off, dst))
        fixed = sorted(set(range(length)) - {r['offset'] + i for r in rels for i in range(4)})
        for off in (fixed[0], fixed[-1]):
            bad = bytearray(x)
            bad[off] ^= 1
            require(not R.compare(bad, target, rels)['relocation_qualified'], 'body mutation')
        print(hex(a), length, 'raw', info['comparison']['raw_equal_bytes'], 'fixed', len(fixed),
              'CFI', len(info['cfi']) - 1)
    require(tables == TABLES.keys() and calls == [(OUTER, 310, IO), (OUTER, 393, IO), (OUTER, 435, INNER),
            (OUTER, 444, IO), (INNER, 76, NESTED), (INNER, 329, NESTED)], 'call graph')
    require(all(image.operand(0x2e325b0, off) == OUTER for off in (121, 210)), 'two parent edges')
    print('225 table entries, six internal calls, two parent edges, eight code and eight table mutations')
    return [by_addr[OUTER], by_addr[INNER]]


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    meta, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.objects:
        doc, data = collect(image, args.objects)
        rows = check(image, doc, data)
        if args.write:
            meta.write_text(json.dumps(doc, indent=2) + '\n', encoding="utf-8")
            bodies.write_bytes(data)
        require(doc == json.loads(meta.read_text(encoding="utf-8")) and data == bodies.read_bytes(), 'rebuild')
        print('object replay equal')
    else:
        rows = check(image, json.loads(meta.read_text(encoding="utf-8")), bodies.read_bytes())
