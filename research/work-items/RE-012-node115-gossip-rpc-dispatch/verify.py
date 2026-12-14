"""Bind node #115 gossip dispatch and compare its compiler-produced exemption callback."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-002-node115-std-census')]
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections

ENTRY = 0x5a39840
# Each key is the address of the opcode, not the displacement field.
CALLS = {
    0x5a603d9: 0x5a50650, 0x4770fe7: 0x4774c50, 0x477106e: 0x5ce5310,
    0x4774e09: 0x47849c0, 0x4774e4f: 0x47849c0, 0x4784ae0: 0x476bf70, 0x4784aee: 0x476fb90,
    0x5a5fffe: 0x5617370, 0x5a60018: 0x59db3a0, 0x5a6002d: 0x5a50650,
    0x5a61255: 0x5ab4390, 0x5a6146e: 0x5860970,
    0x5a5dbe9: 0x4fac310, 0x5a5dc0e: 0x4fac7e0, 0x5a5de24: 0x5617370,
    0x5a5de3c: 0x59db3a0, 0x5a5e1a7: 0x4dce320, 0x5a5e1e4: 0x5acca00,
    0x56173a8: 0x59db990, 0x59db400: 0x4ef76e0,
    0x5a5d772: 0x4dc0950, 0x5a5d7b4: 0x4ddb720, 0x5a5d830: 0x4de4340,
    0x4de4376: 0x51d9c50, 0x5aaa9d9: 0x4fb65f0,
}
for a, b, dest in [
    (0x4fb6659, 0x4fb5d72, 0x59681d0), (0x4fb6676, 0x4fb5d92, 0x5967060),
    (0x4fb6698, 0x4fb5db4, 0x4e055d0), (0x4fb66b8, 0x4fb5dfb, 0x5b56e10),
]:
    CALLS[a] = CALLS[b] = dest
SLOTS = {
    0x5a5e3a2: (0x64e7520, 0x47710e0), 0x5a5e3c6: (0x64e7520, 0x47710e0),
    0x5a60136: (0x64e7528, 0x4770f40),
    0x5a62480: (0x64e7360, 0x4784130), 0x5a5e358: (0x64e7360, 0x4784130),
    0x5a5fecf: (0x64e0990, 0x1629690), 0x5a5dd0f: (0x64e0990, 0x1629690),
    0x5a61539: (0x64ebfb0, 0x5a5dbc0),
}
READS = {
    0x5a5e38b: ('488d0d', 0x93ab32), 0x5a5e3af: ('488d0d', 0x93ab3c),
    0x4770f9f: ('488d0d', 0x432e0f),
    0x5aaa0c7: ('488d0d', 0x939ed4), 0x5aaa0e2: ('488d35', 0x93c27a),
    0x5aaa0ff: ('488d35', 0x93c297), 0x5aaa11c: ('488d35', 0x457680),
    0x5aaa139: ('488d35', 0x93c28b), 0x5aaa189: ('488d15', 0x430d15),
    0x5aaa1de: ('488d15', 0x436d5d), 0x5aaa233: ('488d15', 0x43d2ae),
    0x5a62486: ('488d05', ENTRY), 0x5a5e362: ('488d05', ENTRY),
    0x5a6263a: ('4c8d05', 0x64b8500), 0x5a6243d: ('0f1005', 0x93ab94),
    0x5a5e310: ('660f1005', 0x93ab1f),
}
LITERALS = {
    0x93ab32: b'gossip_rpc', 0x93ab3c: b'gossip_rpc_reserved_parent',
    0x432e0f: b'net_utils/src/ip_semaphore.rs',
    0x93ab94: b'gossip_rpc_block', 0x93ab1f: b'gossip_rpc_reque',
    0x93c27a: b'Peer-only request', 0x93c28b: b'rate limited',
    0x93c297: b'no client blocks to serve', 0x457680: b'too many client blocks requested',
    0x430d15: b'\x1cinvalid client block range: \xc0\x01-\xc0\x00',
    0x436d5d: b'\x1eclient block round too small: \xc0\x04 <= \xc0\x00',
    0x43d2ae: b'\x1eclient block round too large: \xc0\x03 > \xc0\x00',
}
# Short contiguous raw instruction intervals, end exclusive. Full surrounding
# FDE hashes below make the unexported portions independently checkable.
RANGES = [
    (0x5a5e384, 0x5a5e3cc), (0x5a6013c, 0x5a6014b), (0x5a603d1, 0x5a603e3),
    (0x47710fb, 0x477116a), (0x47711d7, 0x477120e), (0x477139f, 0x47713e7),
    (0x4771436, 0x4771479), (0x4770f62, 0x477100d), (0x4771044, 0x4771073),
    (0x4774e22, 0x4774e5c), (0x4784ac2, 0x4784b26), (0x476fbc9, 0x476fc11),
    (0x5a6243d, 0x5a6250c), (0x5a625e0, 0x5a625f0), (0x5a62633, 0x5a62641),
    (0x5a5e310, 0x5a5e384), (0x4784414, 0x478447b),
    (0x5a5fdf0, 0x5a5fdfb), (0x5a5feb4, 0x5a5fed5), (0x5a5ff76, 0x5a60032),
    (0x5a600d6, 0x5a6013c), (0x5a60175, 0x5a60179), (0x5a601f7, 0x5a6022a),
    (0x5a60e9b, 0x5a60eca), (0x5a60f4d, 0x5a60f58), (0x5a60fbc, 0x5a6101c),
    (0x5a6143f, 0x5a61473), (0x5a61503, 0x5a6153f),
    (0x5a5dbc0, 0x5a5dc4b), (0x5a5dc9c, 0x5a5dcfb),
    (0x5a5ddc0, 0x5a5de9d), (0x5a5e10d, 0x5a5e1fb),
    (0x59db3ba, 0x59db3df), (0x59db4c3, 0x59db4d9), (0x59db554, 0x59db55f),
    (0x59db629, 0x59db6a9), (0x59dba8d, 0x59dbae2),
    (0x5a5d725, 0x5a5d7b9), (0x5a5d7f0, 0x5a5d835), (0x51d9c90, 0x51d9c97),
    (0x2b6a7d2, 0x2b6a834), (0x5a6b620, 0x5a6b685),
    (0x4fb6654, 0x4fb66bd), (0x4fb5d72, 0x4fb5e00),
]
IMMEDIATES = {
    0x5a5e392: 'be10000000ba02000000', 0x5a5e3b6: 'be02000000ba02000000',
    0x5a600f5: '41bd40050000', 0x5a60114: '41bd20020000',
    0x5a6247b: 'be3c000000', 0x5a5e353: 'be3c000000',
    0x5a6000b: 'ba01000000b9e8030000', 0x5a5de31: 'b910270000',
    0x5a5dcd7: '4983ff63', 0x5a5dc16: '4181fc7f000001', 0x5a60f4d: '48c783400e0000e8030000',
    0x5a5d7f0: '48817d60f1490200', 0x5a5d820: '48817d60f0490200',
    0x478442b: '48b8002cb15707000000',
}


def read(image, va, size):
    off = image.offset(va)
    return image.blob[off:off + size]


def operand(addr, raw, prefix, expected):
    require(raw[:-4] == bytes.fromhex(prefix), f'opcode at {addr:#x}')
    actual = addr + len(raw) + struct.unpack('<i', raw[-4:])[0]
    require(actual == expected, f'operand at {addr:#x}')


def bindings(image):
    slots = image.relative()
    edges = []
    for addr, (prefix, dest) in {**READS, **{k: ('e8', v) for k, v in CALLS.items()},
                                 **{k: ('ff15', v[0]) for k, v in SLOTS.items()}}.items():
        raw = read(image, addr, len(prefix) // 2 + 4)
        operand(addr, raw, prefix, dest)
        edge = dict(site=hex(addr), raw=raw.hex(), destination=hex(dest))
        if addr in SLOTS:
            require(slots[dest] == SLOTS[addr][1], f'GOT resolution at {addr:#x}')
            dest = slots[dest]
            edge['relative_addend'] = hex(dest)
        if addr not in READS:
            image.exact_fde(dest)
        edges.append(edge)
    for va, data in LITERALS.items():
        require(read(image, va, len(data)) == data, f'literal at {va:#x}')
    for va, data in IMMEDIATES.items():
        require(read(image, va, len(data)//2).hex() == data, f'immediate at {va:#x}')
    pointers = {0x64b8518: 0x5a5e290, 0x64e76f0: 0x5a5d5a0, 0x64e7430: 0x5a62220}
    for slot, dest in pointers.items():
        require(slots[slot] == dest, f'relative slot at {slot:#x}')
        image.exact_fde(dest)
    fdes = {image.fde(a) for a in [ENTRY, *CALLS, *READS, *SLOTS, *(a for a, _ in RANGES)]}
    for start, end in RANGES:
        require(image.fde(start) == image.fde(end - 1), 'cross-FDE sample')
    return dict(edges=edges, slots={hex(a): hex(b) for a, b in pointers.items()},
                literals={hex(a): b.hex() for a, b in LITERALS.items()},
                samples={hex(a): read(image, a, b - a).hex() for a, b in RANGES},
                fdes=[dict(start=hex(a), end=hex(b), file_offset=hex(image.offset(a)),
                           size=b-a, sha256=digest(read(image, a, b-a))) for a, b in sorted(fdes)])


def compiled(path):
    # Follow the constructor's PC-relative pointer instead of searching for target bytes.
    obj = path.read_bytes()
    secs = sections(obj)
    data = {s['name']: obj[s['offset']:s['offset'] + s['size']] for s in secs}
    funcs = {name: (body, rels) for names, body, rels in object_functions(obj) for name in names}
    ctor, = [name.removeprefix('.text.') for name in data if name.startswith('.text.') and 'gossip_rpc..Counter$u20$as$u20$core..default..Default' in name]
    candidates = []
    for off, info, addend in struct.iter_unpack('<QQq', data['.rela.text.' + ctor]):
        sec = struct.unpack_from('<H', data['.symtab'], 24 * (info >> 32) + 6)[0]
        name = secs[sec]['name'].removeprefix('.text.')
        if 'FnOnce9call_once' in name:
            require((info & 0xffffffff, addend) == (2, -4), 'callback relocation')
            require(data['.text.' + ctor][off-3:off] == b'\x48\x8d\x05', 'expected callback LEA')
            candidates.append((off, name))
    (pos, name), = candidates
    body, rels = funcs[name]
    require(not rels, 'unexpected callback relocation')
    others = {}
    for fragment in ('7Counter7exceeds', '9GossipRpc7respond'):
        fn, = [key for key in funcs if '10gossip_rpc' + fragment in key]
        others[fragment] = len(funcs[fn][0])
    return body, dict(constructor=ctor.split('17h')[0], operand_offset=pos, symbol=name.split('17h')[0], bytes=len(body),
                      raw_sha256=digest(body), other_source_sizes=others)


def controls(image, source, target):
    tests = 0
    for i in range(len(source)):
        mutant = bytearray(source)
        mutant[i] ^= 1
        require(not compare(mutant, target, [])['relocation_qualified'], 'callback mutant survived')
        tests += 1
    for addr, prefix, dest in [(0x5a5de3c, 'e8', 0x59db3a0), (0x5a62486, '488d05', ENTRY)]:
        mutant = bytearray(read(image, addr, len(prefix) // 2 + 4))
        mutant[-4] ^= 1
        try:
            operand(addr, mutant, prefix, dest)
        except ValueError:
            tests += 1
        else:
            raise AssertionError('displacement mutant survived')
    # Alter only the derived relocation view.
    slots = image.relative()
    original = slots[0x64e7528]
    try:
        slots[0x64e7528] = original + 1
        try:
            bindings(image)
        except ValueError as exc:
            require(str(exc) == 'GOT resolution at 0x5a60136', 'wrong rejection')
            tests += 1
        else:
            raise AssertionError('GOT mutant survived')
    finally:
        slots[0x64e7528] = original
    return tests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('objects', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = load_image()
    proof = bindings(image)
    _, end = image.exact_fde(ENTRY)
    target = read(image, ENTRY, end - ENTRY)
    (source, one), (other, two) = map(compiled, args.objects)
    require(args.objects[0].resolve() != args.objects[1].resolve(), 'need separate objects')
    require(source == other and one == two, 'two builds disagree')
    result = compare(source, target, [])
    require(result['raw_equal'], 'compiled predicate differs')
    record = dict(start=ENTRY, end=end, target_body_sha256=digest(target),
                  source_offset=0, source_body_sha256=digest(source),
                  target_hex=target.hex(), relocations=[], comparison=result, builds=[one, two])
    doc = dict(target_sha256=SHA256, records=[record], **proof,
               rejected_controls=controls(image, source, target))
    for path, content in [('records.json', json.dumps(doc, indent=2) + '\n'),
                          ('rebuilt.hex', source.hex() + '\n')]:
        if args.write:
            (HERE / path).write_text(content)
        require((HERE / path).read_text() == content, f'{path} changed')
    print(f'{SHA256}: {len(proof["edges"])} operands, {len(proof["fdes"])} FDEs, '
          f'{len(source)} raw-equal bytes, two builds, {doc["rejected_controls"]} rejected controls')


if __name__ == '__main__':
    main()
