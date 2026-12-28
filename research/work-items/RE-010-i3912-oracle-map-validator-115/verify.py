"""#3912. Full-FDE comparison for the iii and ppp map conversion. No node execution."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-action-wire-unwind-records'))
import records as frames
from records import close, unwind
from byte_progress import compare, digest, require

START, END = 0x46c73f0, 0x46c7f4a
NAME = 'validate_prices'
DOC, BODY, PLACED = (HERE / name for name in ('comparison.json', 'body.bin', 'placed.bin'))
HINTS = {
    0x392d7d0: 'BTreeMap', 0x4590750: 'VecDeque', 0x635de30: '_rjem_sdallocx',
    0x3cdc4e0: 'insert', 0x390c0c0: 'dying_next', 0x421a8b0: 'lookup', 0x43099f0: 'decimal',
    0x421e9d0: 'scaled', 0x3d57b80: 'err..L1Err', 0x1680c10: 'unwrap_failed',
    0x3908620: 'dying_next', 0x1681e40: 'panic_const_sub_overflow', 0x46ec090: 'L1MapIntoIter',
    0x46eb3e0: 'L1Map$', 0x63f0a50: '_Unwind_Resume', 0x1680cab: 'panic_in_cleanup',
}


def locations(objects, names):
    found = {}
    for obj in objects:
        for j, (_, _, section, at, size) in enumerate(obj.syms):
            if not section or size != 24:
                continue
            name = obj.symbol(j)
            if name not in names:
                continue
            kind, sym, extra = obj.relocations(section)[at]
            require(kind == 1, 'location path pointer')
            _, _, strings, base, _ = obj.syms[sym]
            length, line, col = struct.unpack_from('<QII', obj.section(section), at + 8)
            start = base + extra
            path = obj.section(strings)[start:start+length]
            found[name] = [path.decode(), line, col]
    require(names == found.keys(), 'compiled location set')
    return found


def extract(node, folder):
    objects, functions = [], {}
    for path in sorted((folder / 'objects').glob('probe.*.rcgu.o')):
        blob = path.read_bytes()
        if blob[:4] != b'\x7fELF':
            continue
        obj = unwind.Object(blob)
        objects.append(obj)
        for names, sec, off, size in obj.functions():
            for name in names:
                functions.setdefault(name, []).append((obj, sec, off, size))
    (obj, sec, off, size), = functions[NAME]
    require(size == END - START, 'source extent')
    body = obj.body(sec, off, size)[0]
    result = unwind.cause(obj.frame(sec, off), node.unwind.frame(START))
    frame = frames.record(obj, NAME, sec, off, START, 2746, result, HERE.name)
    edges = node.operands(START, END)
    fields, refs, helpers, data = [], [], {}, set()
    for at, kind, name, add in frames.relocations(obj, sec, off, off+size):
        fields.append(dict(offset=at, width=4, kind=kind, addend=add))
        _, dest = edges[at]
        target = node.dynamic[dest][1] if kind == 9 else dest
        refs.append([name, dest, target])
        if kind == 2:
            data.add(name)
        elif name in functions and name not in helpers:
            (o, k, start, n), = functions[name]
            code, masks = o.body(k, start, n)
            want = node.body(target, node.ends[target])
            helpers[name] = dict(code=code.hex(), fields=[list(row) for row in masks],
                                 equal=unwind.same_code(code, masks, want),
                                 unwind=unwind.cause(o.frame(k, start), node.unwind.frame(target)))
    return dict(target_sha256=unwind.SHA256, start=START, end=END, symbol=NAME, body_sha256=digest(body),
                relocations=fields, refers=refs, locations=locations(objects, data),
                helpers=helpers, frame=frame), body


def replay(node, doc, body, report=False):
    require(doc['target_sha256'] == unwind.SHA256 and doc['symbol'] == NAME, 'identity')
    require((doc['start'], doc['end'], node.ends[START]) == (START, END, END), 'extent')
    require(len(body) == END-START and digest(body) == doc['body_sha256'], 'source')
    fields, edges = doc['relocations'], node.operands(START, END)
    require(len(fields) == 40 and sorted(edges) == [f['offset'] for f in fields], 'operands')
    close.check_fields(node, START, fields, edges)
    target = node.body(START, END)
    score = compare(body, target, fields)
    require(score['non_relocation_bytes'] == 2746 and score['relocation_qualified'], 'fixed bytes')
    frame = doc['frame']
    require((frame['start'], frame['symbol'], frame['literal']) == (START, NAME, 2746), 'frame')
    require(frames.verdict(node, frame) == frame['result'] == 'equal', 'unwind')
    placed = bytearray(body)
    names, code, data = {}, {}, {}
    for f, (name, dest, addr) in zip(fields, doc['refers'], strict=True):
        at = f['offset']
        require(f['kind'] in (2, 4, 9) and f['width'] == 4 and f['addend'] == -4, 'field')
        require(placed[at:at+4] == bytes(4) and edges[at][1] == dest, 'displacement')
        if f['kind'] == 9:
            require(node.dynamic[dest] == (8, addr), 'GOT')
        else:
            require(dest == addr, 'direct')
        struct.pack_into('<i', placed, at, dest + f['addend'] - START - at)
        require(names.setdefault(name, dest) == dest, 'inconsistent destination')
        if f['kind'] == 2:
            path, line, col = doc['locations'][name]
            kind, text = node.dynamic[addr]
            require(kind == 8 and path.encode() == node.body(text, text+len(path)), 'filename')
            require(struct.pack('<QII', len(path), line, col) == node.body(addr+8, addr+24), 'location')
            data[addr] = (path, line, col)
        else:
            require(HINTS[addr] in name and code.setdefault(addr, name) == name, 'callee role')
        if report:
            print(f'+{at} {dest:#x} -> {addr:#x}', data.get(addr) or HINTS[addr])
    require(code.keys() == HINTS.keys() and len(data) == 2, 'referents')
    require(set(doc['helpers']) == set(code.values()) - {'_rjem_sdallocx', '_Unwind_Resume'}, 'helpers')
    for addr, name in code.items():
        if name not in doc['helpers']:
            continue
        row = doc['helpers'][name]
        compiled, actual = bytes.fromhex(row['code']), node.body(addr, node.ends[addr])
        require(unwind.same_code(compiled, row['fields'], actual) == row['equal'], 'helper result')
        if report:
            print(f'{addr:#x} helper {len(compiled)}/{len(actual)} fixed equal={row["equal"]}',
                  'unwind', row['unwind'])
    require(placed == target, 'placement')
    if report:
        print('raw', score['raw_equal_bytes'], 'fixed 2746/2746, placed 2906/2906, CIE/FDE/LSDA equal')
    return bytes(placed)


def controls(node, doc, body):
    def reject(copy, b=body):
        try:
            replay(node, copy, b)
        except ValueError:
            return
        raise AssertionError('accepted change')
    for changed in (bytes([body[0] ^ 1])+body[1:], body[:-1]):
        reject(dict(doc, body_sha256=digest(changed)), changed)
    for at in range(40):
        bad = deepcopy(doc)
        bad['refers'][at][2] += 1
        reject(bad)
    for field in ('cie', 'fde', 'lsda'):
        bad = deepcopy(doc)
        blob = bytearray.fromhex(bad['frame'][field])
        blob[-1] ^= 1
        bad['frame'][field] = blob.hex()
        reject(bad)
    bad = deepcopy(doc)
    next(iter(bad['locations'].values()))[1] += 1
    reject(bad)
    print('46 corruptions rejected')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    node = close.Node()
    require(digest(node.data) == unwind.SHA256, 'wrong node')
    print('Linux x86-64 node #115', unwind.SHA256, hex(START), hex(END))
    require(args.build or not args.write, 'need objects')
    doc, body = extract(node, args.build) if args.build else (json.loads(DOC.read_bytes()), BODY.read_bytes())
    placed = replay(node, doc, body, True)
    if args.controls:
        controls(node, doc, body)
    if args.write:
        DOC.write_text(json.dumps(doc, indent=1) + '\n')
        BODY.write_bytes(body)
        PLACED.write_bytes(placed)
    else:
        require(doc == json.loads(DOC.read_bytes()) and body == BODY.read_bytes() and placed == PLACED.read_bytes(),
                'build or placement drift')
        require(doc['frame'] in frames.stored(), 'missing unwind record')
