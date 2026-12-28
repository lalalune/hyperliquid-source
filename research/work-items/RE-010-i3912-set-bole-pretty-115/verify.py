"""RE-010 #3912. Compare the full second pretty SetBole writer and switch on node #115."""
import argparse
from collections import Counter, defaultdict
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

START, END, TABLE = 0x46b68e0, 0x46b735b, 0x7d6ef4
LABELS = 'e r b btp P Ps mu f t dp du pmv pma pmu rl mbs adl ri'.split()
DOC, BODY, LINKED = (HERE / f for f in ('comparison.json', 'body.bin', 'placed.bin'))


def objects(directory):
    functions = defaultdict(list)
    for path in sorted(directory.glob('vote_msgpack-*.rcgu.o')):
        blob = path.read_bytes()
        if blob[:4] != b'\x7fELF':
            continue
        obj = unwind.Object(blob)
        for names, section, offset, size in obj.functions():
            for name in names:
                functions[name].append((obj, section, offset, size))
    return functions


def operand(obj, k, at, kind, add, target_section, offset):
    _, sym, _ = obj.relocations(k)[at]
    data, pos = obj.place((kind, sym, add + 4))
    raw = obj.section(data)
    if at - offset == 0x27:
        entries = []
        for place, (rel, index, extra) in sorted(obj.relocations(data).items()):
            _, _, ref, value, _ = obj.syms[index]
            require(rel == 2 and ref == target_section and place == 4*len(entries), 'switch relocation')
            entries.append(value + extra - place - offset)
        require(pos == 0 and raw == bytes(72) and len(entries) == 18, 'switch')
        return dict(table=entries)
    if obj.section_name(data).startswith('.data.rel.ro'):
        rel, index, extra = obj.relocations(data)[pos]
        require(rel == 1, 'Location pointer')
        _, _, sec, value, _ = obj.syms[index]
        length, line, col = struct.unpack_from('<QII', raw, pos + 8)
        name = obj.section(sec)[value+extra:value+extra+length]
        require(name.endswith(b'/src/ser.rs'), 'serde_json Location')
        return dict(location=[line, col])
    size = obj.syms[sym][4] or len(raw) - pos
    require(0 < size <= len(raw)-pos, 'literal extent')
    return dict(literal=raw[pos:pos+size].decode())


def extract(node, directory):
    functions = objects(directory)
    name, = [s for s in functions if '7SetBole' in s and 'PrettyFormatter' in s and
             s.startswith('_RINvXNv') and '9serializeQ' in s]
    (obj, section, offset, size), = functions[name]
    require(size == END-START, f'unexpected size {size}')
    body = obj.body(section, offset, size)[0]
    edges = node.operands(START, END)
    cause = unwind.cause(obj.frame(section, offset), node.unwind.frame(START))
    frame = frames.record(obj, name, section, offset, START, 2267, cause, HERE.name)
    fields, refs, helpers = [], [], {}
    for at, kind, sym, add in frames.relocations(obj, section, offset, offset+size):
        dest = edges[at][1]
        fields.append(dict(offset=at, kind=kind, width=4, addend=add))
        record = dict(symbol=sym, destination=dest)
        if kind == 2:
            record.update(operand(obj, section, offset+at, kind, add, section, offset))
        elif kind == 4 and sym in functions and sym not in helpers:
            candidates = [item for item in functions[sym] if item[0] is obj] or functions[sym]
            (o, sec, begin, length), = candidates
            code, masks = o.body(sec, begin, length)
            helpers[sym] = dict(code=code.hex(), masks=list(map(list, masks)),
                                equal=unwind.same_code(code, masks, node.body(dest, node.ends[dest])))
        refs.append(record)
    return dict(target_sha256=unwind.SHA256, start=START, end=END, body_sha256=digest(body),
                symbol=name, relocations=fields, references=refs, helpers=helpers, frame=frame), body


def check(node, doc, body, report=False):
    require(doc['target_sha256'] == unwind.SHA256 and digest(body) == doc['body_sha256'], 'hash')
    require(doc['start'] == START and doc['end'] == node.ends[START] == END, 'extent')
    require('7SetBole' in doc['symbol'] and 'PrettyFormatter' in doc['symbol'], 'writer')
    frame = doc['frame']
    require(frame['symbol'] == doc['symbol'] and frame['start'] == START and frame['literal'] == 2267, 'frame')
    require(frames.verdict(node, frame) == frame['result'] == 'equal', 'unwind')
    fields = doc['relocations']
    edges = node.operands(START, END)
    require(len(fields) == 104 and sorted(edges) == [f['offset'] for f in fields], 'operand coverage')
    close.check_fields(node, START, fields, edges)
    target = node.body(START, END)
    score = compare(body, target, fields)
    require(score['relocation_qualified'] and score['non_relocation_bytes'] == 2267, 'fixed bytes')
    placed, names, seen, counts = bytearray(body), {}, {}, Counter()
    for f, ref in zip(fields, doc['references'], strict=True):
        at, kind = f['offset'], f['kind']
        sym, dest = ref['symbol'], ref['destination']
        require(f['width'] == 4 and f['addend'] == -4 and body[at:at+4] == bytes(4), 'field')
        require(edges[at][1] == dest and names.setdefault(sym, dest) == dest, 'destination')
        struct.pack_into('<i', placed, at, dest + f['addend'] - (START + at))
        if kind == 4:
            h = doc['helpers'][sym]
            same = unwind.same_code(bytes.fromhex(h['code']), h['masks'], node.body(dest, node.ends[dest]))
            require(same == h['equal'] == (dest != 0x43bd910), 'helper comparison')
            seen[dest] = same
            label = 'direct'
        elif kind == 9:
            if dest == 0x64df508:
                require(sym == 'memcpy' and node.dynamic[dest] == (6, 0), 'memcpy slot')
            else:
                require(dest == 0x64df730 and 'panic' in sym and node.dynamic[dest] == (8, 0x1680e60), 'panic')
            label = 'GOT'
        elif kind == 2 and 'table' in ref:
            entries = ref['table']
            require(at == 0x27 and dest == TABLE and len(entries) == 18, 'table location')
            boundaries = {i.address for i in node.md.disasm(body, START)}
            for j, (tag, offset) in enumerate(zip(LABELS, entries, strict=True)):
                require(START+offset in boundaries, 'table entry')
                require(struct.pack('<i', START+offset-TABLE) == node.body(TABLE+4*j, TABLE+4*j+4), 'table bytes')
                if report:
                    print(f'DD.{tag} word {j+2} -> {START+offset:#x}')
            label = 'switch'
        elif kind == 2 and 'location' in ref:
            ptr_type, ptr = node.dynamic[dest]
            size, line, col = struct.unpack('<QII', node.body(dest+8, dest+24))
            require(ptr_type == 8 and node.body(ptr, ptr+size).endswith(b'/serde_json/src/ser.rs'), 'file')
            require([line, col] == ref['location'], 'line')
            label = 'Location'
        else:
            value = ref['literal'].encode()
            require(kind == 2 and value and node.body(dest, dest+len(value)) == value, 'literal')
            label = 'literal'
        counts[label] += 1
        if report:
            print(f'+{at:#05x} {kind} {dest:#x} {label}', ref.get('literal', sym))
    require(counts == dict(direct=51, GOT=6, literal=44, switch=1, Location=2), 'operand classes')
    require(len(seen) == 18 and sum(seen.values()) == 17, 'helper set')
    require(placed == target, 'placement')
    if report:
        print(unwind.SHA256, 'raw', digest(body), 'placed', digest(placed))
        print(sum(a == b for a, b in zip(body, target)), 'raw, 2267 fixed, 2683 placed, equal unwind')
        print(dict(counts), '17/18 immediate direct target bodies equal outside their own fields')
    return bytes(placed)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    node = close.Node()
    if args.objects:
        doc, body = extract(node, args.objects)
    else:
        require(not args.write, 'fresh objects required')
        doc, body = json.loads(DOC.read_text()), BODY.read_bytes()
    placed = check(node, doc, body, True)
    if args.write:
        DOC.write_text(json.dumps(doc, indent=1) + '\n')
        BODY.write_bytes(body)
        LINKED.write_bytes(placed)
    original = json.loads(DOC.read_text())
    require(placed == LINKED.read_bytes() and body == BODY.read_bytes(), 'body files')
    require(doc['relocations'] == original['relocations'], 'rebuild fields')
    require(check(node, original, BODY.read_bytes()) == placed, 'stored comparison')
    # Recompute every displacement and check the entire jump table under single-field changes.
    for key, rows in [('addend', doc['relocations']), ('table', doc['references'][0]['table'])]:
        for i, row in enumerate(rows):
            if key == 'addend':
                row[key] += 1
            else:
                rows[i] += 1
            try:
                check(node, doc, body)
            except ValueError as failure:
                require(str(failure) in ('field', 'table entry', 'table bytes'), str(failure))
            else:
                raise ValueError('missed change')
            finally:
                if key == 'addend':
                    row[key] -= 1
                else:
                    rows[i] -= 1
        print(len(rows), key, 'changes rejected')


if __name__ == '__main__':
    main()
