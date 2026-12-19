"""Validate the seven Locus ctr definitions, their branches and target referents."""
import json
from pathlib import Path
import struct
import sys

ROOT = Path("research/work-items")
PACKET = ROOT / "RE-010-i3919-exchange-ctr-writer"
PRIOR = ROOT / "RE-010-i3919-exchange-counter-fields"
sys.path.insert(0, str(ROOT / "RE-010-i3919-exchange-locus-sinks"))
from replay import SHA, census, require, sha, unwind

FIELD, CTR, EMPTY = 0x2b70aa0, 0x2c6de30, 0x26a1db0
AC, GROUP, LAST, STAMP = 0x2418800, 0x2458c30, 0x24595d0, 0x27568f0
MATCH = {
    FIELD: '9ctr_field17h', CTR: 'ExchangeCounters$GT$9serialize', EMPTY: '9predicate5empty',
    AC: 'AbstractionCounters', GROUP: '6nested', LAST: '6nested', STAMP: 'Stamp$GT$9serialize',
}
EXTERNAL = {0x25e7670: 'write_map_len', 0x25e7940: 'write_array_len',
            0x25e8750: 'write_str', 0x25e9c70: 'write_uint', 0x227e960: 'collect_str'}


def expected():
    ctr, inner = [json.loads((d/'census.json').read_text()) for d in (PACKET, PRIOR)]
    require(ctr['target_sha256'] == inner['target_sha256'] == SHA, 'target')
    writer, = ctr['windows']
    bindings = {
        FIELD: [(20, 0x604fd6), (36, 0x25e8750), (61, CTR)],
        CTR: [(r['offset'], r['dest']) for r in writer['operands']],
        EMPTY: [(65, 0x456700)],
    }
    for w in inner['windows']+[inner['stamp']]:
        bindings[w['start']] = [(x, dest) for x, dest, _ in w['copies'][0]['bindings']]
    return bindings


def inspect(directory, image):
    objects, functions = {}, {}
    for path in sorted((directory/'chain').glob('borrow.borrow*.rcgu.o')):
        obj = census.Obj(path)
        objects[path] = (obj, unwind.Object(path.read_bytes()))
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append((path, fn))
    require(len(objects) == 8, 'unit count')
    definitions = {}
    for a, pattern in MATCH.items():
        defs = [(path, fn) for name, variants in functions.items() if pattern in name
                for path, fn in variants if len(fn[1]) == image.fdes[a]['end']-a]
        definitions[a], = defs
    edges, external, records, report = [], {}, [], []
    raw_total = size = slots = 0
    for a, operands in expected().items():
        path, (name, body, fields, sec, pos) = definitions[a]
        obj, frames = objects[path]
        frame = frames.frame(sec, pos)
        require(frame['lsda'] is None and unwind.cause(frame, image.frame(a)) == 'equal', 'frame')
        raw = image.body(a, len(body))
        masks = census.rows_for(definitions[a][1])
        result = census.byte_progress.compare(body, raw, masks)
        require(result['relocation_qualified'], 'code comparison')
        placed, refs = bytearray(body), []
        for (x, typ, sym, add), (off, target) in zip(fields, operands, strict=True):
            require(x == off and add == -4 and body[x:x+4] == bytes(4), f'operand {a:#x} {x} vs {off} add {add}')
            symbol = (sym.name or obj.sections[sym['st_shndx']].name).removeprefix('.text.')
            if target in MATCH or target in EXTERNAL:
                require(typ == 4 and body[x-1] == (0xe9 if target in (CTR, STAMP) and
                        a in (FIELD, LAST) else 0xe8), 'call or tail jump')
                (unit, dest), = functions[symbol]
                if target in MATCH:
                    require((unit, dest) == definitions[target], 'callee symbol')
                    if unit == path:
                        require(obj.referent(sym, 0)[:2] == dest[3:5], 'local callee definition')
                    else:
                        require(sym['st_shndx'] == 'SHN_UNDEF', 'cross-unit symbol')
                    edges.append((a+x-1, target, unit == path))
                else:
                    role = EXTERNAL[target]
                    require(role in symbol, 'helper role')
                    item = (symbol, len(dest[1]), image.fdes[target]['end']-target, sha(dest[1]))
                    require(external.setdefault(target, item) == item, 'shared helper')
            else:
                require(typ == 2, 'data relocation')
                idx, at, length = obj.referent(sym, 0)
                data = obj.bytes(idx)
                n = 16 if a == EMPTY else length or len(data)
                key = data[at:at+n]
                start = image._offset('.rodata', target)
                require(len(key) == n and key == image.data[start:start+n], 'constant')
                if a == FIELD:
                    require(key == b'ctr', 'caller literal')
            delta = target - (a+x+4)
            struct.pack_into('<i', placed, x, delta)
            require(struct.pack('<i', delta+1) != raw[x:x+4], 'shifted operand')
            refs.append((x, typ, symbol, target))
        require(placed == raw and placed[:-1] != raw and placed+b'\0' != raw, 'placement')
        for j in range(len(body)):
            placed[j] ^= 1
            require(placed != raw, 'bit flip')
            placed[j] ^= 1
        if a == FIELD:
            mask = [(x, 4) for x, *_ in fields]
            hits = [v for v, f in image.fdes.items() if f['end']-v == len(body)
                    and unwind.same_code(body, mask, image.body(v, len(body)))]
            require(len(hits) == 27 and [v for v in hits if image.body(v, len(body)) == raw] == [a],
                    'field ambiguity')
            require([v for v in hits if v+65+struct.unpack_from('<i', image.body(v, 92), 61)[0]
                     == CTR] == [FIELD], 'field tail uniqueness')
        size += len(body)
        slots += len(fields)
        raw_total += result['raw_equal_bytes']
        records.append((name, body, refs, frame))
        report.append(f"{a:#x} length {len(body)} raw {result['raw_equal_bytes']} slots {len(fields)} "
                      f"unwind equal {sha(body)} {name}")
    require(set(external) == set(EXTERNAL) and len(edges) == 10, 'edge set')
    for pc, target, local in edges:
        report.append(f"{pc:#x} -> {target:#x} " + ('same object' if local else 'cross object'))
    for dest, item in sorted(external.items()):
        name, n, m, digest = item
        report.append(f"{dest:#x} helper {n} vs {m} {digest} {name}")
    report.append(f'{size} bytes, {raw_total} raw, {size-slots*4} outside {slots} slots, '
                  f'{size} bit flips rejected, no new windows')
    return records, report


if __name__ == '__main__':
    left, right = map(Path, sys.argv[1:])
    require(left.resolve() != right.resolve(), 'independent builds')
    image = unwind.load_target()
    require(sha(image.data) == SHA, 'digest')
    first, second = [inspect(d, image) for d in (left, right)]
    require(first == second, 'two builds')
    print('RE-010 #3919 Linux x86-64 node #115', SHA)
    print(*first[1], sep='\n')
