"""RE-010 #3912. Compare compiler string operands and their referenced slice descriptors."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path[:0] = [str(ITEMS / 'RE-010-i3912-action-wire-closing-table'),
                str(ITEMS / 'RE-010-alt-action-deserializers'), str(ROOT / 'tools')]
import close
import rebuild
from byte_progress import compare, compare_data, digest, require

# For each object body, check all listed operand offsets at each of its node copies.
ORDER = 'RE-005-action-order-2026bb0'
VAULT = 'RE-005-i3912-create-vault-content'
DELAYED = 'RE-005-i3912-json-delayed-action'
DEPLOY = 'RE-002-node115-deps-wave-deployments'
USERS = [
    (ORDER, (0x2026bb0, 0x39dca30), (1704, 2028, 3502)),
    (ORDER, (0x20c8420, 0x399d740, 0x571e250), (2041, 2582, 4311)),
    (VAULT, (0x3a08700, 0x2080ee0, 0x56aa8a0), (302, 534, 2868, 3777, 4810, 5068, 5459)),
    (VAULT, (0x3a88d40, 0x20f9610), (283, 2151, 2659, 2938, 3607, 4039)),
    (DELAYED, (0x3fd7b40,), (2595, 3419, 4305, 4953, 5300, 5386, 5472)),
    (DEPLOY, (0x216e6a0,), (2206, 5198, 5303)),
    (DEPLOY, (0x2176c40,), (2347, 5166, 5484)),
    (DEPLOY, (0x21a3cc0,), (296, 2600, 3727)),
]


def archive(packet, start):
    p = ITEMS / packet
    path = p / ('census.json' if packet == DEPLOY else 'comparison.json')
    doc = json.loads(path.read_bytes())
    require(doc['target_sha256'] == close.unwind.SHA256, 'packet target')
    row, = [r for r in doc['records'] if r['start'] == start]
    src = doc['sources'][row['source']] if 'sources' in doc else row
    offset = src['source_offset']
    body = (p / 'bodies.bin').read_bytes()[offset:offset + row['end'] - start]
    require(digest(body) == src['source_body_sha256'], 'reader digest')
    return body, src


def deployment(objects, write):
    path = HERE / 'deployment.json'
    if objects:
        functions = rebuild.read_objects(objects)
        found = {}
        for packet, (user, *_), sites in USERS:
            if packet != DEPLOY:
                continue
            body, src = archive(packet, user)
            (_, _, fields), = [r for r in functions if r[1] == body]
            require([f for f, _ in fields] == src['relocations'], 'deployment fields')
            found[str(user)] = dict(sha256=digest(body), operands={str(f['offset']): ref for f, ref in fields
                                                                   if f['offset'] in sites})
        text = json.dumps(found, indent=1, sort_keys=True) + '\n'
        if write:
            path.write_text(text)
        if path.read_text() != text:
            tag, values = found[str(0x21a3cc0)]['operands']['296']
            if tag == 'strings':
                print('SetPerpAnnotation compiler diagnostic', bytes.fromhex(values[0]).decode())
            raise ValueError('compiled deployment names or fields differ')
    return json.loads(path.read_bytes())


def verify(node, deps):
    rows = {}
    for packet, users, sites in USERS:
        body, src = archive(packet, users[0])
        fields = src['relocations']
        for user in users:
            end = node.ends[user]
            require(compare(body, node.body(user, end), fields)['relocation_qualified'], 'fixed instruction bytes')
            operands = node.operands(user, end)
            for at in sites:
                i, = [i for i, f in enumerate(fields) if f['offset'] == at]
                f = fields[i]
                require((f['kind'], f['width'], f['addend']) == (2, 4, -4), 'PC32')
                if packet == DEPLOY:
                    row = deps[str(user)]
                    require(row['sha256'] == digest(body), 'deployment origin')
                    kind, value = row['operands'][str(at)]
                else:
                    kind, value = src['refers'][i]
                use, va = operands[at]
                require(use == 'lea' and kind in ('bytes', 'strings'), 'string operand')
                if kind == 'strings':
                    value, = value
                literal = bytes.fromhex(value)
                ref = [user, at, users[0], packet, digest(body)]
                if kind == 'strings':
                    typ, dest = node.dynamic[va]
                    require(typ == 8, 'slice relocation')
                    add(rows, va, struct.pack('<QQ', 0, len(literal)), literal, ref, dest)
                    va = dest
                add(rows, va, literal, literal, ref, None)
    return rows


def add(rows, va, data, literal, ref, dest):
    entry = dict(address=va, text=literal.decode(), section='.data.rel.ro' if dest else '.rodata',
                 size=len(data), sha256=digest(data), relocations=[], users=[])
    if dest:
        entry['relocations'].append(dict(offset=0, width=8, kind=8, addend=dest))
    row, binary = rows.setdefault(va, (entry, data))
    require(binary == data and row['text'] == entry['text'] and row['relocations'] == entry['relocations'],
            'inconsistent source objects')
    row['users'].append(ref)


def check(node, row, data, relocs):
    a, n = row['address'], row['size']
    require(node.section(a) == node.section(a+n-1) == row['section'], 'section')
    result = compare_data(data, node.body(a, a+n), relocs, node.dynamic, a)
    require(result['raw_equal'], 'data differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--objects', type=Path)
    args = parser.parse_args()
    node = close.Node()
    print('Linux x86-64 #115', close.unwind.SHA256)
    rows = verify(node, deployment(args.objects, args.write))
    records, raw, controls = [], bytearray(), 0
    for a, (row, data) in sorted(rows.items()):
        relocs = row['relocations']
        check(node, row, data, relocs)
        tests = [(data[:-1], relocs), (data[:-1] + bytes([data[-1] ^ 1]), relocs)]
        if relocs:
            dest = relocs[0]['addend']
            require(rows[dest][1] == row['text'].encode(), 'pointee')
            tests.extend([(data, []), (data, [dict(relocs[0], addend=dest+1)])])
        for candidate, relocations in tests:
            try:
                check(node, row, candidate, relocations)
            except ValueError:
                controls += 1
            else:
                raise ValueError('accepted altered string or descriptor')
        print(f"{a:#x} {len(data)} bytes, {len(row['users'])} references, {row['text']}")
        records.append(dict(row, offset=len(raw)))
        raw.extend(data)
    print(len(records), 'objects,', len(raw), 'bytes,', controls, 'controls rejected')
    text = json.dumps(dict(target_sha256=close.unwind.SHA256, records=records), indent=1, sort_keys=True) + '\n'
    index, binary = HERE / 'strings.json', HERE / 'strings.bin'
    if args.write:
        index.write_text(text)
        binary.write_bytes(raw)
    require(index.read_text() == text and binary.read_bytes() == raw, 'stored string evidence')


if __name__ == '__main__':
    main()
