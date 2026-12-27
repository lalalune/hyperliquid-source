"""RE-010 #3912. Compare the complete StrRead GasAuctionChange reader, operands and unwind."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in ('RE-010-node115-action-wire-open-readers',
               'RE-010-alt-action-deserializers', 'RE-010-i3912-action-wire-unwind-records')]
import compare as earlier
import rebuild as rb
import records as frames
from byte_progress import digest, require

START, END, PATTERN = earlier.FUNCTIONS['gas']
BODY = HERE / 'body.bin'
DOC = HERE / 'comparison.json'
PLACED = HERE / 'placed.bin'
LEDGER = frames.HERE / 'unwind.jsonl'


def destinations(node, fields):
    operands = node.operands(START, END)
    frames.close.check_fields(node, START, fields, operands)
    require(sorted(operands) == [f['offset'] for f in fields], 'operand coverage')
    result = []
    for f in fields:
        at = f['offset']
        require(f['width'] == 4 and f['addend'] == -4 and f['kind'] in (2, 4, 9), 'field')
        _, dest = operands[at]
        target = dest
        if f['kind'] == 9:
            kind, target = node.dynamic[dest]
            require(kind == 8, 'GOT slot')
        result.append([at, dest, target])
    return result


def extract(folder, node):
    functions, shared = {}, {}
    for path in sorted((folder / 'build/objects').glob('*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        records, data = rb.read_object(path)
        shared.update(data)
        for name, body, fields in records:
            functions[name] = body, fields, path

    name, = [n for n, (b, _, _) in functions.items() if re.search(PATTERN, n) and len(b) == END - START]
    body, fields, path = functions[name]
    fields.sort(key=lambda r: r[0]['offset'])
    relocs = [f for f, _ in fields]
    targets = destinations(node, relocs)
    refs, helpers = [], {}
    for (f, (kind, value)), (_, _, target) in zip(fields, targets, strict=True):
        if kind == 'symbol' and f['kind'] == rb.PC32 and value in shared:
            kind, value = shared[value](f['addend'])
        refs.append([kind, value])
        if kind == 'symbol' and value in functions:
            code, rows, _ = functions[value]
            candidate = dict(symbol=value, code=code.hex(), relocations=[r for r, _ in rows])
            require(helpers.setdefault(hex(target), candidate) == candidate, 'one helper per address')
    obj = frames.unwind.Object(path.read_bytes())
    (_, sec, offset, size), = [r for r in obj.functions() if name in r[0]]
    require(obj.relaxed(sec, offset, body, node.body(START, END)), 'relocation instruction')
    result = frames.unwind.cause(obj.frame(sec, offset), node.unwind.frame(START))
    frame = frames.record(obj, name, sec, offset, START, size - 4 * len(fields), result, HERE.name)
    return dict(target_sha256=rb.SHA, start=START, end=END, symbol=name, body_sha256=digest(body),
                relocations=relocs, refers=refs, targets=targets, helpers=helpers, frame=frame), body


def replay(node, image, doc, body, report=False):
    require(doc['target_sha256'] == rb.SHA, 'wrong digest')
    require((doc['start'], doc['end'], image.ends[START]) == (START, END, END), 'extent')
    require(re.search(PATTERN, doc['symbol']) and digest(body) == doc['body_sha256'], 'source')
    fields = doc['relocations']
    require(len(fields) == 20 and destinations(node, fields) == doc['targets'], 'field targets')
    target = image.body(START)
    require(len(body) == 743 and rb.compare(body, target, fields)['relocation_qualified'], 'fixed bytes')
    frame = doc['frame']
    require((frame['start'], frame['symbol'], frame['literal']) == (START, doc['symbol'], 663), 'frame source')
    require(frames.verdict(node, frame) == frame['result'] == 'equal', 'unwind')
    checked, matched, different = {}, set(), set()
    placed = bytearray(body)
    for field, ref, (at, dest, callee) in zip(fields, doc['refers'], doc['targets'], strict=True):
        kind, value = ref
        require(placed[at:at+4] == bytes(4), 'unlinked field')
        struct.pack_into('<i', placed, at, dest - (START + at + 4))
        status = 'address only'
        if field['kind'] == 2:
            require(kind in ('bytes', 'strings', 'data'), 'PC32 referent')
            if kind != 'data':
                require(rb.refers(image, START, at, ref), f'literal {at}')
                checked[at] = value
                status = kind + ' equal'
        elif hex(callee) in doc['helpers']:
            row = doc['helpers'][hex(callee)]
            require(ref == ['symbol', row['symbol']], 'helper identity')
            code, actual = bytes.fromhex(row['code']), image.body(callee)
            status = f'helper {len(code)}/{len(actual)}'
            if len(code) == len(actual):
                require(rb.compare(code, actual, row['relocations'])['relocation_qualified'], 'helper code')
                matched.add(callee)
                status += ' equal outside fields'
            else:
                different.add(callee)
                status += ' extent mismatch'
        else:
            require(at == 733 and ref == ['symbol', '_Unwind_Resume'], 'missing callee')
        if report:
            print(f'+{at} {dest:#x} -> {callee:#x} {status}')
    require(checked == {284: b'GasAuctionChangeParams'.hex(), 291: ['64', '73', '69', '6d'],
                        602: [b'newtype variant'.hex()]}, 'names')
    require(len(matched) == 7 and different == {0x3ef1a90, 0x3fd9320, 0x3ef3450, 0x46ec8e0}, 'callee set')
    require(bytes(placed) == target, 'placement')
    if report:
        raw = sum(a == b for a, b in zip(body, target))
        print(f'raw {raw}/743, fixed 663/663, after 20 target-derived displacements 743/743')
        print('CIE, resolved FDE and LSDA equal')
    return bytes(placed)


def controls(node, image, doc, body):
    def reject(d, b):
        try:
            replay(node, image, d, b)
        except ValueError:
            return
        raise ValueError('accepted corruption')

    for data in (bytes([body[0] ^ 1]) + body[1:], body[:-1]):
        reject(dict(doc, body_sha256=digest(data)), data)
    reject(dict(doc, end=END-1), body)
    reject(dict(doc, relocations=doc['relocations'][:-1]), body)
    bad = deepcopy(doc)
    bad['targets'][0][2] += 1
    reject(bad, body)
    bad = deepcopy(doc)
    bad['refers'][4][1][0] = '6d'
    reject(bad, body)
    for key in ('cie', 'fde', 'lsda'):
        bad = deepcopy(doc)
        data = bytearray.fromhex(bad['frame'][key])
        data[-1] ^= 1
        bad['frame'][key] = data.hex()
        reject(bad, body)
    old, before = next((r, b) for r, b in earlier.stored() if r['key'] == 'gas')
    result = earlier.judge(node.unwind, old, before)
    require((result['differing'], result['first'], result['last']) == (24, 552, 576), 'original control')
    reject(dict(doc, body_sha256=digest(before)), before)
    print('original 24-byte difference at +552..+576 and 9 corruptions rejected')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    node = frames.close.Node()
    image = rb.Image(node.data)
    print('Linux x86-64 node #115', rb.SHA, hex(START), hex(END))
    if args.build:
        doc, body = extract(args.build, node)
    else:
        require(not args.write, 'supply --build')
        doc, body = json.loads(DOC.read_bytes()), BODY.read_bytes()
    placed = replay(node, image, doc, body, True)
    if args.controls:
        controls(node, image, doc, body)
    if args.write:
        DOC.write_text(json.dumps(doc, indent=1) + '\n')
        BODY.write_bytes(body)
        PLACED.write_bytes(placed)
    else:
        require(doc == json.loads(DOC.read_bytes()) and body == BODY.read_bytes() and placed == PLACED.read_bytes(),
                'different build')
        require(doc['frame'] in frames.stored(), 'missing ledger row')
