"""RE-010 #3912. Compare the complete OrderWireSerde pretty writer, operands and unwind."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in ('RE-010-alt-action-deserializers',
                                                  'RE-010-i3912-action-wire-unwind-records')]
import rebuild as rb
import records as frames
from byte_progress import digest, require

START, END, PATTERN = 0x2893980, 0x2893c79, r'5OrderNt.*PrettyFormatter'
BODY = HERE / 'body.bin'
DOC = HERE / 'comparison.json'
PLACED = HERE / 'placed.bin'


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


def location(obj, section, start):
    # Keep the crate-relative path. Checkout prefixes differ.
    k, sym, add = obj.relocations(section)[start + 694]
    _, _, sec, addr, _ = obj.syms[sym]
    require((k, add) == (2, -4), 'location operand')
    length, line, column = struct.unpack_from('<QII', obj.section(sec), addr + 8)
    kind, index, displacement = obj.relocations(sec)[addr]
    _, _, strings, at, _ = obj.syms[index]
    require(kind == 1, 'location pointer')
    at += displacement
    path = obj.section(strings)[at:at+length].decode()
    require(path.endswith('/serde_json-1.0.154/src/ser.rs'), 'compiled path')
    return ['serde_json/src/ser.rs', line, column]


def extract(folder, node):
    functions, shared = {}, {}
    for path in sorted((folder / 'objects').glob('*.o')):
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
            if target in (0x293ad50, 0x293bc40):
                by_offset = {r['offset']: ref for r, ref in rows}
                key, entry, error = (by_offset[i] for i in (11, 21, 46))
                require(key[0] == 'bytes' and entry[0] == error[0] == 'symbol', 'field wrapper')
                require(error[1] == refs[4][1], 'common error function')
                nested, _, _ = functions[entry[1]]
                candidate.update(key=key[1], entry=entry[1], entry_bytes=len(nested))
            require(helpers.setdefault(hex(target), candidate) == candidate, 'one helper per address')
    obj = frames.unwind.Object(path.read_bytes())
    (_, sec, offset, size), = [r for r in obj.functions() if name in r[0]]
    require(obj.relaxed(sec, offset, body, node.body(START, END)), 'relocation instruction')
    result = frames.unwind.cause(obj.frame(sec, offset), node.unwind.frame(START))
    frame = frames.record(obj, name, sec, offset, START, size - 4 * len(fields), result, HERE.name)
    return dict(target_sha256=rb.SHA, start=START, end=END, symbol=name, body_sha256=digest(body),
                relocations=relocs, refers=refs, targets=targets, helpers=helpers, frame=frame, location=location(obj, sec, offset)), body


def replay(node, image, doc, body, report=False):
    require(doc['target_sha256'] == rb.SHA, 'wrong digest')
    require((doc['start'], doc['end'], image.ends[START]) == (START, END, END), 'extent')
    require(re.search(PATTERN, doc['symbol']) and digest(body) == doc['body_sha256'], 'source')
    fields = doc['relocations']
    require(len(fields) == 25 and destinations(node, fields) == doc['targets'], 'field targets')
    target = image.body(START)
    require(len(body) == 761 and rb.compare(body, target, fields)['relocation_qualified'], 'fixed bytes')
    frame = doc['frame']
    require((frame['start'], frame['symbol'], frame['literal']) == (START, doc['symbol'], 661), 'frame source')
    require(frames.verdict(node, frame) == frame['result'] == 'equal', 'unwind')
    checked, matched = {}, set()
    require(image.operand(0x291df40, 239) == START, 'ModifyAction caller')
    placed = bytearray(body)
    for field, ref, (at, dest, callee) in zip(fields, doc['refers'], doc['targets'], strict=True):
        kind, value = ref
        require(placed[at:at+4] == bytes(4), 'unlinked field')
        struct.pack_into('<i', placed, at, dest - (START + at + 4))
        status = 'address only'
        if field['kind'] == 2:
            require(kind in ('bytes', 'strings', 'data'), 'PC32 referent')
            if kind == 'data':
                require(at == 694, 'unexpected data')
                length, line, col = struct.unpack('<QII', image.at(dest + 8, 16))
                path = image.at(image.pointers[dest], length).decode()
                require(path.endswith('/' + doc['location'][0]) and doc['location'] ==
                        ['serde_json/src/ser.rs', line, col] == ['serde_json/src/ser.rs', 2022, 9], 'location')
                status = 'serde_json/src/ser.rs:2022:9 (crate relative)'
            else:
                require(rb.refers(image, START, at, ref), f'literal {at}')
                checked[at] = value
                status = kind + ' equal'
        elif hex(callee) in doc['helpers']:
            row = doc['helpers'][hex(callee)]
            require(ref == ['symbol', row['symbol']], 'helper identity')
            code, actual = bytes.fromhex(row['code']), image.body(callee)
            status = f'helper {len(code)}/{len(actual)}'
            require(rb.compare(code, actual, row['relocations'])['relocation_qualified'], 'helper code')
            matched.add(callee)
            status += ' equal outside fields'
            if at in (580, 615):
                key, entry_target, length = ('t', 0x2598f40, 2219) if at == 580 else ('c', 0x2595e40, 231)
                require(row['key'] == key.encode().hex() and rb.refers(image, callee, 11, ('bytes', row['key'])), 'key')
                require(image.operand(callee, 21) == entry_target and image.operand(callee, 46) == doc['targets'][4][1], 'wrapper')
                require('serialize_entry' in row['entry'] and row['entry_bytes'] == length, 'entry')
                status += f', key {key}, nested {entry_target:#x} extent mismatch {length}/{len(image.body(entry_target))}'
        elif at in (372, 395, 728):
            require(ref == ['symbol', '_rjem_sdallocx'] and callee == 0x635de30, 'allocator')
        else:
            require(at in (736, 757) and ref == ['symbol', '_Unwind_Resume'] and callee == 0x63f0a50, 'unwind resume')
        if report:
            print(f'+{at} {dest:#x} -> {callee:#x} {status}')
    require(checked == dict(zip((252, 326, 434, 485, 538), ('61', '62', '70', '73', '72'))), 'keys')
    require(len(matched) == 11 and set(map(hex, matched)) == set(doc['helpers']), 'callee set')
    require(bytes(placed) == target, 'placement')
    if report:
        raw = sum(a == b for a, b in zip(body, target))
        print(f'raw {raw}/761, fixed 661/661, after 25 target-derived displacements 761/761')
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
    bad['refers'][2][1] = '6d'
    reject(bad, body)
    for key in ('cie', 'fde', 'lsda'):
        bad = deepcopy(doc)
        data = bytearray.fromhex(bad['frame'][key])
        data[-1] ^= 1
        bad['frame'][key] = data.hex()
        reject(bad, body)
    for address in ('0x293ad50', '0x293bc40'):
        bad = deepcopy(doc)
        bad['helpers'][address]['key'] = '62'
        reject(bad, body)
    bad = deepcopy(doc)
    bad['location'][1] += 1
    reject(bad, body)
    print('12 corruptions rejected')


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
        DOC.write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
        BODY.write_bytes(body)
        PLACED.write_bytes(placed)
    else:
        require(doc == json.loads(DOC.read_bytes()) and body == BODY.read_bytes() and placed == PLACED.read_bytes(),
                'different build')
        require(doc['frame'] in frames.stored(), 'missing ledger row')
