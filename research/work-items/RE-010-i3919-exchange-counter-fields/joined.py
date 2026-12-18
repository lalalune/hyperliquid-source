"""Check four previously compared bodies and six internal edges in one object."""
import json
from pathlib import Path
import struct
import sys

PACKET = Path('research/work-items/RE-010-i3919-exchange-counter-fields')
sys.path.insert(0, str(PACKET))
from replay import census, require, sha, sinks, unwind

FUNCTIONS = {
    0x2418800: '5locus5write17h',
    0x2458c30: '15serialize_field17h',
    0x24595d0: '5locus6nested17h',
    0x27568f0: 'clock..Stamp$GT$9serialize17h',
}


def inspect(directory, image, expected):
    paths = sorted((directory/'joined').glob('borrow.borrow*.rcgu.o'))
    require(len(paths) == 2, 'two code generation units')
    main, other = map(census.Obj, paths)
    frame_source = unwind.Object(paths[0].read_bytes())
    by_addr = {}
    for start, pattern in FUNCTIONS.items():
        fn, = [f for f in main.funcs if pattern in f[0]]
        by_addr[start] = fn
    helpers, edges, results, lines = {}, [], [], []
    for start, (name, body, rel, section, pos) in by_addr.items():
        row = expected[start]
        frame = frame_source.frame(section, pos)
        require(unwind.cause(frame, image.frame(start)) == 'equal', 'frame')
        require(frame['range'] == len(body) == row['end']-start, 'extent')
        raw = image.body(start, len(body))
        require(sha(body) == row['body_sha256'] and sha(raw) == row['target_body_sha256'], 'body')
        mask = [dict(offset=x, type=typ, addend=add) for x, typ, _, add in rel]
        require(mask == row['relocations'], 'mask')
        result = census.byte_progress.compare(body, raw, row['relocations'])
        require(result['relocation_qualified'] and result['raw_equal_bytes'] == row['raw_equal_bytes'],
                'raw comparison')
        placed = bytearray(body)
        bindings = []
        for ref, prior, binding in zip(rel, row['operands'], row['copies'][0]['bindings'], strict=True):
            x, typ, sym, add = ref
            off, dest, end = binding
            role = prior['role']
            require(off == x and add == -4, 'relocation position')
            symbol = (sym.name or main.sections[sym['st_shndx']].name).removeprefix('.text.')
            if typ == 2:
                idx, at, size = main.referent(sym, add+4)
                data = main.bytes(idx)
                key = data[at:at+(size or len(data))]
                require(key == role.encode() and len(key) == end-dest == 1, 'object key')
                require(image.data[image._offset('.rodata', dest)] == key[0], 'target key')
            else:
                require(typ == 4 and image.fdes[dest]['end'] == end, 'function extent')
                require(body[x-1] == (0xe9 if start == 0x24595d0 and role == 'Stamp' else 0xe8),
                        'call or tail opcode')
                if dest in by_addr:
                    callee = by_addr[dest]
                    require(callee[0] == symbol, 'wrong internal symbol')
                    sec, where, _ = main.referent(sym, add+4)
                    require((sec, where) == callee[3:5], 'wrong local definition')
                    edges.append((start+x-1, dest))
                else:
                    fn, = [f for obj in (main, other) for f in obj.funcs if f[0] == symbol]
                    require(role in symbol, 'external role')
                    value = (dest, symbol, len(fn[1]), end-dest, sha(fn[1]))
                    require(helpers.setdefault(role, value) == value, 'helper identity')
            bindings.append((x, symbol, dest))
            delta = dest - (start+x+4)
            struct.pack_into('<i', placed, x, delta)
            require(struct.pack('<i', delta+1) != raw[x:x+4], 'shifted operand')
        require(placed == raw, 'placement')
        for j in range(len(body)):
            placed[j] ^= 1
            require(placed != raw, 'corruption')
            placed[j] ^= 1
        results.append((name, body, frame, bindings))
        lines.append(f"{start:#x} {len(body)} raw {result['raw_equal_bytes']} fields {len(rel)} "
                     f"frame equal {sha(body)} {name}")
    require(edges == [(0x2418b1c, 0x2458c30), (0x2418b53, 0x2458c30), (0x2418b8d, 0x2458c30),
                      (0x2418be3, 0x27568f0), (0x2418c1b, 0x24595d0), (0x245960b, 0x27568f0)],
            'edge set')
    for pc, dest in edges:
        lines.append(f'{pc:#x} -> {dest:#x} {by_addr[dest][0]}')
    require(len(helpers) == 5, 'external helpers')
    for role, (address, symbol, n, m, digest) in sorted(helpers.items()):
        lines.append(f'{role} {address:#x} source {n} target {m} {digest} {symbol}')
    return results, helpers, lines


def main():
    a, b = map(Path, sys.argv[1:])
    require(a.resolve() != b.resolve(), 'independent builds')
    doc = json.loads((PACKET/'census.json').read_text())
    image = unwind.load_target()
    require(sha(image.data) == doc['target_sha256'] == sinks.SHA, 'node digest')
    expected = {w['start']: w for w in doc['windows']+[doc['stamp']]}
    left, right = [inspect(d, image, expected) for d in (a, b)]
    require(left == right, 'cross-build drift')
    print('Linux x86-64 node #115', sinks.SHA)
    print(*left[2], sep='\n')
    print('two builds agree, one object each, 2320 bytes, six internal edges, zero new windows')


if __name__ == '__main__':
    main()
