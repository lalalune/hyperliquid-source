"""Replay the HIP-3 SetSubDeployerInput writer at 0x459ec70 against Linux node #115."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / d) for d in ('RE-010-alt-action-serializers', 'RE-010-i3912-action-wire-unwind-records')]
import rebuild as rb
import records as frames
from byte_progress import require, digest

START, END, CALLER = 0x459ec70, 0x459f3a1, 0x467d650
OTHER, OTHER_END, OTHER_CALLER = 0x45a09f0, 0x45a11c3, 0x467bc00
NEGATIVE = HERE / 'rmp.bin'
LITERALS = [b'SetSubDeployerInput', b'variant', b'Address', b'User', b'user', b'allowed']
BODY, DOC = HERE / 'body.bin', HERE / 'record.json'


def bindings(node, record):
    """Decode all external operands and follow R_X86_64_RELATIVE slots in #115."""
    operands = node.operands(START, END)
    rows = record['relocations']
    require(sorted(operands) == [field['offset'] for field in rows], 'operand coverage')
    frames.close.check_fields(node, START, rows, operands)
    result = []
    for field in rows:
        offset = field['offset']
        use, address = operands[offset]
        dest = address
        if field['kind'] == 9:
            kind, dest = node.dynamic[address]
            require(kind == 8, 'relative slot')
        result.append([offset, hex(address), hex(dest)])
    return result


def caller(image, caller_start, writer):
    parent = next(r for r in json.loads((rb.HERE / 'comparison.json').read_text())['records'] if r['start'] == caller_start)
    calls = [f['offset'] for f in parent['relocations'] if f['kind'] == 4 and image.operand(caller_start, f['offset']) == writer]
    require(len(calls) == 1 and image.at(caller_start + calls[0] - 1, 1) == b'\xe8', 'incoming call')
    return caller_start + calls[0] - 1


def extract(folder, image, node):
    objects = sorted((folder / 'target' / rb.TRIPLE / 'release/deps').glob('alt_action_harness-*.rcgu.o'))
    candidates, siblings, shared = [], [], {}
    for path in objects:
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        functions, data = rb.read_object(path)
        shared.update(data)
        for name, code, fields in functions:
            if 'ContentSerializer' in name and 'serialize_newtype_struct' in name and len(code) >= 1750:
                print('object', len(code), digest(code), name)
                if len(code) == END - START:
                    candidates.append((path, name, code, fields))
                elif len(code) == 1955:
                    siblings.append((code, fields))
    require(len(candidates) == 1, 'one complete 1841-byte writer')
    path, name, code, fields = candidates[0]
    fields = [(f, shared.get(w[1], w) if w[0] == 'symbol' and f['kind'] == 2 else w) for f, w in fields]
    (r,), body = rb.records(image, {START: ((name, code, fields), 'literals')}, b'')
    obj = frames.unwind.Object(path.read_bytes())
    (names, sec, offset, size), = [fn for fn in obj.functions() if name in fn[0] and fn[3] == len(body)]
    require(obj.relaxed(sec, offset, body, image.body(START)), 'relocation instruction')
    result = frames.unwind.cause(obj.frame(sec, offset), node.unwind.frame(START))
    frame = frames.record(obj, name, sec, offset, START, size - 4 * len(fields), result, 'hip3-sub-deployer')
    (sibling, sibling_fields), = siblings
    names = [bytes.fromhex(value) for _, (kind, value) in sibling_fields if kind == 'bytes']
    require(b'SetSubDeployerInput' in names and b'variant' in names, 'sibling model')
    return dict(target_sha256=rb.SHA, records=[r], targets=bindings(node, r), frame=frame,
                candidate=dict(start=OTHER, end=OTHER_END, length=len(sibling), sha256=digest(sibling),
                               target_sha256=digest(image.body(OTHER)))), body, sibling


def replay(image, node, doc, body):
    require(doc['target_sha256'] == rb.SHA and len(body) == END - START, 'digest or length')
    record, = doc['records']
    require((record['start'], record['end'], record['source_offset']) == (START, END, 0), 'extent')
    require(len(record['relocations']) == 45 and all(f['addend'] == -4 and f['width'] == 4 and
            f['kind'] in (2, 4, 9) for f in record['relocations']), 'fields')
    total = rb.measure(image, [record], body)
    require([bytes.fromhex(v) for k, v in record['refers'] if k == 'bytes'] == LITERALS, 'wire names')
    require(bindings(node, record) == doc['targets'], 'resolved target')
    require({366, 524} <= {f['offset'] for f in record['relocations']}, 'nested serializers')
    for i, (field, (kind, v)) in enumerate(zip(record['relocations'], record['refers'], strict=True)):
        if kind == 'bytes':
            require(field['kind'] == 2, 'literal reference')
        else:
            require(kind == 'symbol' and field['kind'] in (4, 9), 'symbol reference')
            if field['offset'] == 366:
                require('Hip3SubDeployerActionVariant' in v and doc['targets'][i][2] == '0x44a48f0', 'variant')
            if field['offset'] == 524:
                require('serialize_newtype_struct' in v and doc['targets'][i][2] == '0x459eb40', 'address')
    frame = doc['frame']
    require(frame['start'] == START and frame['literal'] == 1661 and rb.short(frame['symbol']) == record['symbol'],
            'frame identity')
    require(frames.verdict(node, frame) == frame['result'] == 'equal', 'unwind')
    return total


def controls(image, node, doc, body):
    def changed(change):
        bad, data = deepcopy(doc), bytearray(body)
        change(bad, data)
        try:
            replay(image, node, bad, bytes(data))
        except (ValueError, KeyError, IndexError):
            return
        raise ValueError('changed input accepted')

    def opcode(bad, data):
        data[0] ^= 1
        bad['records'][0]['source_body_sha256'] = digest(bytes(data))

    changed(opcode)
    changed(lambda d, b: b.pop())
    changed(lambda d, b: d['records'][0].update(end=END - 1))
    changed(lambda d, b: d['records'][0]['relocations'].pop())
    changed(lambda d, b: d['records'][0]['refers'][3].__setitem__(1, b'SetSubDeployerInpux'.hex()))
    changed(lambda d, b: d['targets'][0].__setitem__(2, '0x0'))
    for field in ('cie', 'fde', 'lsda'):
        def corrupt(d, b):
            data = bytearray.fromhex(d['frame'][field])
            data[-1] ^= 1
            d['frame'][field] = data.hex()
        changed(corrupt)
    print('9 corruptions rejected')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, help='output directory from build.sh')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    node = frames.close.Node()
    image = rb.Image(node.data)
    print('node #115', rb.SHA, 'call', hex(caller(image, CALLER, START)), 'to', hex(START))
    if args.build:
        doc, body, sibling = extract(args.build, image, node)
        replay(image, node, doc, body)
        if args.write:
            DOC.write_text(json.dumps(doc, indent=1) + '\n')
            BODY.write_bytes(body)
            NEGATIVE.write_bytes(sibling)
        saved = json.loads(DOC.read_text())
        require(sibling == NEGATIVE.read_bytes(), "sibling rebuild differs")
        require(body == BODY.read_bytes() and doc['records'] == saved['records'] and doc['targets'] == saved['targets'],
                'rebuild differs')
    else:
        require(not args.write, 'use --write with --build')
    doc, body = json.loads(DOC.read_text()), BODY.read_bytes()
    sibling = NEGATIVE.read_bytes()
    require(image.ends[OTHER] == OTHER_END and len(sibling) == 1955 and
            doc['candidate'] == dict(start=OTHER, end=OTHER_END, length=len(sibling),
                                     sha256=digest(sibling), target_sha256=digest(image.body(OTHER))), 'sibling')
    print('call', hex(caller(image, OTHER_CALLER, OTHER)), 'to', hex(OTHER), '1955 vs 2003 bytes, unmatched')
    print(replay(image, node, doc, body))
    print('45 fields, 1661 fixed bytes, CIE/FDE/LSDA equal')
    if args.controls:
        controls(image, node, doc, body)


if __name__ == '__main__':
    main()
