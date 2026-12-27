"""#3912. Resolve the missing Action call in the MultiSigPayload reader on #115."""
import argparse
import json
from pathlib import Path

import trace as t
from unwind_compare_115 import require

HERE = Path(__file__).resolve().parent
TARGET = 0x2bd6070
SITES = {0x20f00b0: 2072, 0x1f5ab90: 2592}
EDGES = {28: ('lea', 0x24a7c50), 40: ('lea', 0x4325c4), 50: ('call', 0x2e31fb0)}
FIELDS = [[28, 2, -4], [40, 2, -4], [50, 4, -4]]


def extract(folder, node, case, code, control, original):
    data, blob = t.extract(folder, node.unwind, case, code)
    data = json.loads(json.dumps(data))
    require(data['refs'] == control['refs'], 'reader references')
    key = data['refs']['2072'][1]
    require(data['helpers'].keys() == control['helpers'].keys(), 'helper set')
    for name, old in control['helpers'].items():
        new = data['helpers'][name]
        a, b = old['offset'], new['offset']
        if name == key:
            require(new['size'] == 74 and new['fields'] == FIELDS, 'missing helper shape')
            continue
        require(dict(new, offset=a) == old and blob[b:b+new['size']] == original[a:a+old['size']],
                'additional helper changed')
    off = data['helpers'][key]['offset']
    raw = blob[off:off+74]
    functions, shared = {}, {}
    for path in sorted(folder.glob('*.rcgu.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        rows, constants = t.rebuild.read_object(path)
        functions.update({name: (body, fields, path) for name, body, fields in rows})
        shared.update(constants)
    fields, = [fs for body, fs, _ in functions.values() if body == code]
    root = {f['offset']: ref for f, ref in fields}
    tag, symbol = root[2072]
    require(tag == 'symbol' and 'Action$GT$11deserialize' in symbol, 'missing Action symbol')
    body, children, path = functions[symbol]
    require(body == raw, 'reader callee')
    obj = t.compare.Object(path.read_bytes())
    _, sec, at, _ = next(row for row in obj.functions() if symbol in row[0])
    frame = t.compare.frame(obj.frame(sec, at))
    require(frame == t.compare.frame(node.unwind.frame(TARGET)), 'missing Action frame')
    # The parent already references the exact same Display and Error::custom symbols.
    for field, ref in children:
        offset = field['offset']
        if offset == 40:
            if ref[0] == 'symbol':
                ref = shared[ref[1]](field['addend'])
            require(ref[0] == 'bytes' and list(ref) == control['refs']['2900'], 'missing-field format bytes')
        else:
            require(ref == root[{28: 2885, 50: 2913}[offset]], 'nested helper symbol')
    return dict(sha256=t.compare.SHA, body=raw.hex(), fields=FIELDS, frame=frame)


def check(node, img, proof, control, original):
    require(proof['sha256'] == t.compare.SHA and proof['fields'] == FIELDS, 'target or fields')
    require(node.ends[TARGET] == TARGET + 74, 'helper FDE')
    for start, at in SITES.items():
        calls = [off for off, op in node.operands(start, node.ends[start]).items() if op == ('call', TARGET)]
        require(calls == [at], 'caller')
    require(node.operands(TARGET, TARGET+74) == EDGES, 'helper operands')
    refs = control['refs']
    for at, parent in ((28, 2885), (40, 2900), (50, 2913)):
        tag, name = refs[str(parent)]
        dest = EDGES[at][1]
        require(img.operand(t.START, parent) == dest, 'shared operand')
        if at == 40:
            require(tag == 'bytes' and t.rebuild.refers(img, TARGET, at, (tag, name)) is True, 'missing literal')
        else:
            require(tag == 'helper' and t.compare_helper(node, img, control['helpers'][name], original, dest) == 'fixed',
                    'shared helper')
    old = control['helpers'][refs['2072'][1]]
    before = original[old['offset']:old['offset']+old['size']]
    raw = bytes.fromhex(proof['body'])
    require(len(raw) == 74 and old['size'] == 71 and old['fields'] == FIELDS, 'length control')
    rec = dict(offset=0, size=74, fields=FIELDS, frame=proof['frame'])
    require(t.compare_helper(node, img, rec, raw, TARGET) == 'fixed', 'helper comparison')
    require(raw[:65] + raw[68:] == before and raw[65:68] == bytes.fromhex('4889d8'), 'return pointer')
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = t.close.Node()
    img = t.rebuild.Image(node.data)
    case, code = next((c, b) for c, b in t.compare.stored() if c['key'] == 'multisig')
    control = json.loads((HERE / 'bindings.json').read_bytes())
    original = (HERE / 'helpers.bin').read_bytes()
    index = HERE / 'missing.json'
    if args.objects:
        proof = extract(args.objects, node, case, code, control, original)
        check(node, img, proof, control, original)
        if args.write:
            index.write_text(json.dumps(proof, indent=1) + '\n')
        require(json.loads(index.read_bytes()) == proof, 'fresh evidence')
    proof = json.loads(index.read_bytes())
    check(node, img, proof, control, original)
    result = t.compare.judge(node.unwind, case, code)
    require(result['differing'] == 70 and result['unwind_fields_that_differ'] == ['lsda'], 'parent drift')
    print('Linux x86-64 #115', t.compare.SHA)
    print('0x20f00b0 +2072 and 0x1f5ab90 +2592 call 0x2bd6070')
    print('74 bytes, 62 fixed, +65 mov rax, rbx, frame equal excluding CFI padding')
    print('Display 0x24a7c50, format 0x4325c4, custom 0x2e31fb0')
    print('Reader unchanged, 70 fixed bytes and LSDA still differ')


if __name__ == '__main__':
    main()
