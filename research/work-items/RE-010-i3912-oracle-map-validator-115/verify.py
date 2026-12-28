"""#3912. Full-FDE comparison for the iii and ppp map conversion. No node execution."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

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


LOOKUP = 0x421a8b0
JOINT = HERE / 'joint.json'
LOOKUP_TARGETS = {
    0x64df9f8: ('bcmp', None), 0x64df508: ('memcpy', None),
    0x64df498: ('handle_error', 0x141e264), 0x64df480: ('_rjem_malloc', 0x6355830),
    0x64df520: ('panic_const_add_overflow', 0x1681da0),
    0x64df870: ('panic_const_mul_overflow', 0x1681dc0),
}


def lookup_record(node, name, obj, section, start, length):
    entries = frames.relocations(obj, section, start, start+length)
    points = []
    for offset, kind, symbol, addend in entries:
        if kind == 2:
            _, sym, _ = obj.relocations(section)[start+offset]
            data, at = obj.place((kind, sym, addend+4))
            rel, string, extra = obj.relocations(data)[at]
            require(rel == 1, 'PDI path pointer')
            _, _, idx, base, _ = obj.syms[string]
            size, line, col = struct.unpack_from('<QII', obj.section(data), at+8)
            filename = obj.section(idx)[base+extra:base+extra+size].decode()
            points.append([offset, filename, line, col])
    frame = unwind.cause(obj.frame(section, start), node.unwind.frame(LOOKUP))
    return dict(fields=entries, locations=points,
                frame=frames.record(obj, name, section, start, LOOKUP, 248, frame, HERE.name))


def lookup_check(node, doc, record, report=False):
    name, = [symbol for symbol, _, dest in doc['refers'] if dest == LOOKUP]
    helper = doc['helpers'][name]
    body = bytes.fromhex(helper['code'])
    end = node.ends[LOOKUP]
    target, edges = node.body(LOOKUP, end), node.operands(LOOKUP, end)
    require(len(body) == len(target) == 284 and len(edges) == 9, 'lookup extent')
    require(digest(body) == '62d56eaea55110666c76d2eb107f999ab847a8a60273b6640c1d625aabf10a0a',
            'RE-004-i3908-b2 unlinked lookup')
    require([f[0] for f in record['fields']] == sorted(edges), 'lookup fields')
    require(helper['fields'] == [[i, 4] for i in sorted(edges)], 'mask')
    require(record['locations'] == [[i, 'l1/src/asset/pdi.rs', 32, 14] for i in (247, 260)], 'PDI')
    frame = record['frame']
    require(frame['start'] == LOOKUP and frame['symbol'] == name and frame['literal'] == 248,
            'lookup frame identity')
    require(frames.verdict(node, frame) == frame['result'] == 'equal', 'lookup frame')
    syms = list(node.unwind._symtab('.dynsym', '.dynstr'))
    sec = node.unwind.secs['.rela.dyn']
    imports = {slot: syms[info >> 32][0] for slot, info, add in struct.iter_unpack(
        '<QQq', node.data[sec['offset']:sec['offset']+sec['size']]) if (info & 0xffffffff) == 6 and not add}
    placed = bytearray(body)
    for at, kind, symbol, add in record['fields']:
        use, dest = edges[at]
        require(add == -4 and body[at:at+4] == bytes(4), 'lookup addend')
        if at in (247, 260):
            require(kind == 2 and use == 'lea' and dest == 0x6483fb0, 'overflow reference')
            path = b'l1/src/asset/pdi.rs'
            rel, pointer = node.dynamic[dest]
            require(rel == 8 and node.body(pointer, pointer+len(path)) == path and
                    node.body(dest+8, dest+24) == struct.pack('<QII', len(path), 32, 14), 'PDI location')
        else:
            role, va = LOOKUP_TARGETS[dest]
            require(kind == 9 and use == 'indirect' and role in symbol, 'lookup callee')
            if va is None:
                require(imports[dest] == symbol == role, 'lookup import')
            else:
                require(node.dynamic[dest] == (8, va), 'lookup slot')
        struct.pack_into('<i', placed, at, dest+add-LOOKUP-at)
        if report:
            print(f'lookup +{at} {dest:#x}', 'pdi.rs:32:14' if kind == 2 else role)
    require(placed == target, 'lookup placement')
    if report:
        print('lookup fixed 248/248, placed 284/284, CIE/FDE/LSDA equal')


def joint(baseline, update):
    # Keep the original negative comparisons. The new compiler units changed
    # two helpers and the names of local data symbols. The parent is unchanged.
    return dict(baseline, refers=update['refers'], locations=update['locations'],
                helpers={**baseline['helpers'], **update['helpers']})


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
            if target == LOOKUP:
                lookup = lookup_record(node, name, o, k, start, n)
            want = node.body(target, node.ends[target])
            helpers[name] = dict(code=code.hex(), fields=[list(row) for row in masks],
                                 equal=unwind.same_code(code, masks, want),
                                 unwind=unwind.cause(o.frame(k, start), node.unwind.frame(target)))
    return dict(target_sha256=unwind.SHA256, start=START, end=END, symbol=NAME, body_sha256=digest(body),
                relocations=fields, refers=refs, locations=locations(objects, data),
                helpers=helpers, frame=frame), body, lookup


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
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    node = close.Node()
    require(digest(node.data) == unwind.SHA256, 'wrong node')
    print('Linux x86-64 node #115', unwind.SHA256, hex(START), hex(END))
    require(args.build or not args.write, 'need objects')
    baseline, body = json.loads(DOC.read_bytes()), BODY.read_bytes()
    placed = replay(node, baseline, body)
    require(placed == PLACED.read_bytes() and baseline['frame'] in frames.stored(), 'original evidence')
    if args.build:
        doc, compiled, lookup = extract(node, args.build)
        changed = {k: v for k, v in doc['helpers'].items() if v != baseline['helpers'].get(k)}
        update = dict(refers=doc['refers'], locations=doc['locations'], helpers=changed, lookup=lookup)
        require(compiled == body and joint(baseline, update) == doc, 'parent comparison drift')
    else:
        update = json.loads(JOINT.read_bytes())
        doc = joint(baseline, update)
    require(replay(node, doc, body, True) == placed, 'joint placement')
    lookup_check(node, doc, update['lookup'], True)
    if args.controls:
        controls(node, doc, body)
        for i in range(9):
            bad = deepcopy(update['lookup'])
            bad['fields'][i][3] += 1
            try:
                lookup_check(node, doc, bad)
            except ValueError:
                continue
            raise ValueError('undetected lookup relocation change')
        print('9 changed lookup relocations rejected')
    if args.write:
        JOINT.write_text(json.dumps(update, indent=1) + '\n')
    else:
        require(update == json.loads(JOINT.read_bytes()), 'different joint build')
