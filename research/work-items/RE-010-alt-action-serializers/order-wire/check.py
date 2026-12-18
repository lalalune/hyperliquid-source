"""#3912. Follow the first field of all six buffered Order writers in node #115."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[3] / 'tools'))
from byte_progress import compare, digest, require


# OrderAction VA, extent, 'orders' call offset, sequence VA, Order VA, 'a' writer VA, name VA.
CHAINS = (
    (0x2d43420, 755, 147, 0x2512890, 0x28926d0, 0x25119a0, 0x5edf4d),
    (0x2d43980, 675, 131, 0x2510960, 0x2893090, 0x2514470, 0x5edf4d),
    (0x36adc90, 755, 147, 0x45a6560, 0x3be3a60, 0x45a5a50, 0x7db4ea),
    (0x36ad4e0, 675, 131, 0x45a68d0, 0x3be3f10, 0x45a76f0, 0x7db4ea),
    (0x5933b00, 499, 144, 0x4ff0fb0, 0x51789b0, 0x4fef040, 0x91bfe2),
    (0x5934200, 467, 128, 0x4ff0340, 0x5179660, 0x4ff0e80, 0x91bfe2),
)


def trace(read, outer, size, offset, sequence, order, child, name):
    def code(va, pattern):
        expected = bytes.fromhex(pattern)
        require(read(va, len(expected)) == expected, f'instruction at {va:#x}')

    def rel(va, opcode='e8'):
        code(va, opcode)
        field = va + len(bytes.fromhex(opcode))
        return field + 4 + struct.unpack('<i', read(field, 4))[0]

    large = offset in (147, 144)
    first = outer + offset
    second = sequence + (287 if large else 255)
    third = order + (292 if large else 262)
    orders = rel(first - (25 if large else 20), '488d15' if large else '488d35')
    require(read(orders, 6) == b'orders' and rel(first) == sequence, 'orders')
    code(first - 8, 'b906000000' if large else 'ba06000000')
    code(sequence + (173 if large else 157), '4c6be338' if large else '4d6bf638')
    code(sequence + (267 if large else 176), '4983c538' if large else '4983c438')
    require(rel(second) == order, 'sequence item')
    label = rel(order + (244 if large else 214), '488d05' if large else '488d15')
    code(order + (261 if large else 226), '48c74424280e000000')
    key = rel(order + (270 if large else 245), '488d15' if large else '488d35')
    code(third - 5, 'b901000000' if large else 'ba01000000')
    require(read(label, 14) == b'OrderWireSerde' and read(key, 1) == b'a', 'item key')
    require(rel(third) == child, 'asset call')

    # U32 content, then the name and length *in the newtype*, after the allocator.
    if name == 0x5edf4d:
        code(child + (26 if large else 21), '418b00c6442408038944240c' if large else '8b01c604240389442404')
        code(child + (93 if large else 85), 'c644240813' if large else 'c6042413')
        ptr = rel(child + (98 if large else 89), '488d0d')
        code(child + (105 if large else 96), '48894c2410' if large else '48894c2408')
        length = child + (115 if large else 106)
        code(length - 5, '48c7442418' if large else '48c7442410')
    else:
        code(child + (26 if large else 21), '418b28c644240803896c240c' if large else '8b29c6042403896c2404')
        ptr = rel(child + (38 if large else 31), '4c8d2d' if large else '4c8d25')
        code(child + (79 if large else 72), 'c60003896804')
        code(child + (107 if large else 99),
             'c644241813896c241c4c896c242048c7442428' if large else 'c644241013896c24144c8964241848c7442420')
        length = child + (126 if large else 118)
    require(ptr == name and read(ptr, 9) == b'AssetWire', 'asset name')
    require(read(length, 4) == b'\x09\0\0\0', 'asset name length')
    return first, second, third, key, length


def native(image, report=False):
    text, = [s for s in image.sections if s['name'] == '.text']
    for chain in CHAINS:
        outer, size, offset, sequence, order, child, name = chain
        widths = (871, 1197, 412, 321) if offset in (147, 144) else (743, 994, 384, 294)
        extents = size, widths[0], widths[1], widths[2 if name == 0x5edf4d else 3]
        for va, n in zip((outer, sequence, order, child), extents):
            require(image.ends.get(va) == va + n and text['address'] <= va and
                    va + n <= text['address'] + text['size'], f'FDE at {va:#x}')
            if report:
                print('FDE', hex(va), hex(va + n), n, digest(image.body(va)))
        first, second, third, key, length = trace(image.at, *chain)
        if report:
            print('calls', hex(first), hex(second), hex(third), 'a', hex(key),
                  'AssetWire', hex(name), 'length 9 at', hex(length))
        # The original five bytes are a valid prefix. Force 9 -> 5 independently of the name.
        for address in (first + 1, second + 1, third + 1, key, name + 5, length):
            def mutate(va, n):
                data = bytearray(image.at(va, n))
                if va <= address < va + n:
                    data[address - va] ^= 12 if address == length else 1
                return bytes(data)

            try:
                trace(mutate, *chain)
            except ValueError as error:
                if report:
                    print('rejected', hex(address), str(error))
            else:
                raise ValueError(f'missed mutation at {address:#x}')


def objects(image, target, negative=False, separate=False):
    """Use one harness binary only. Resolve symbols before stripping any compiler suffix."""
    from rebuild import TRIPLE, read_object

    functions, literals = {}, {}
    binary = 'shared' if separate else 'alt_action_harness'
    for path in sorted((target / TRIPLE / 'release/deps').glob(binary + '-*.o')):
        obj = path.read_bytes()
        if obj[:4] != b'\x7fELF':
            continue
        require(obj[4:6] == b'\x02\x01' and struct.unpack_from('<HH', obj, 16) == (1, 62), 'ET_REL')
        found, data = read_object(path)
        for name, literal in data.items():
            require(literals.setdefault(name, literal) == literal, 'ambiguous data symbol')
        for name, body, fields in found:
            if any(part in name for part in ('..types..Order$GT$9serialize17h', '15serialize_field17h',
                                             '..VoteGlobalAction$GT$9serialize17h')):
                functions.setdefault(name, []).append((body, fields, path.name, digest(obj)))

    def literal(value):
        return literals.get(value[1], value) if value[0] == 'symbol' else value

    records = {r['start']: r for r in json.loads((HERE.parent / 'comparison.json').read_bytes())['records']}

    # Shorter helpers absent from the historical body set. Preserve every object field.
    for pair, sha, offsets in (
        ((0x45a5a50, 0x4fef040), 'c7970096d9fd65dd3d003715fa0cdf2b9672168b38bc55e3f23f5a39df57a7b7',
         (41, 66, 154, 269, 282, 290, 303, 311, 317)),
        ((0x45a76f0, 0x4ff0e80), '11a742ad14e636f70dd77ab8242df6196c10db80d5e4bcb067fc5fe3912e7cc1',
         (34, 59, 146, 244, 257, 265, 276, 284, 290)),
    ):
        mask = [dict(offset=off, kind=kind, width=4, addend=-4)
                for off, kind in zip(offsets, (2, 9, 9, 9, 4, 9, 4, 4, 9))]
        for va in pair:
            require(va not in records, 'already archived')
            records[va] = dict(source_body_sha256=sha, relocations=mask)

    def measure(symbol, start, wrong=()):
        (body, fields, path, obj), = functions[symbol]
        record = records[start]
        mask = [f for f, _ in fields]
        require(mask == record['relocations'], 'different RELA layout')
        match = compare(body, image.body(start), mask)
        require(match['non_relocation_difference_offsets'] == list(wrong), 'other fixed bytes differ')
        require(match['relocation_qualified'] == (not wrong), 'qualification')
        if not wrong:
            require(digest(body) == record['source_body_sha256'], 'body hash')
        print(symbol, path, obj)
        print('body', digest(body), 'target', hex(start), 'raw', match['raw_equal_bytes'], '/', len(body),
              'fixed', match['equal_non_relocation_bytes'], '/', match['non_relocation_bytes'])
        print('raw differences', match['raw_difference_offsets'])
        print('fixed differences', match['non_relocation_difference_offsets'])

    for large, parent, child, call, pc, length in (
            (True, 0x28926d0, 0x25119a0, 293, 101, 115), (False, 0x2893090, 0x2514470, 263, 92, 106)):
        if separate:
            pc, length = (41, 126) if large else (34, 118)
        name, = [n for n, matches in functions.items() for b, *_ in matches
                 if '..types..Order$GT$9serialize17h' in n and len(b) == len(image.body(parent))]
        (body, fields, *_), = functions[name]
        keys = [literal(link) for field, link in fields if field['kind'] == 2]
        require(keys == [('bytes', s.encode().hex()) for s in ('OrderWireSerde', *'abpsrtc')], 'keys')
        for chain in CHAINS:
            if (chain[2] in (147, 144)) == large:
                measure(name, chain[4])
        field, = [(f, w) for f, w in fields if f['offset'] == call]
        require(field[0] == dict(offset=call, width=4, kind=4, addend=-4) and
                body[call - 1] == 0xe8 and field[1][0] == 'symbol', 'PLT32')
        helper = field[1][1]
        require('SerializeStruct$GT$15serialize_field17h' in helper, 'struct field')
        (code, refs, *_), = functions[helper]
        expected = b'Asset' if negative else b'AssetWire'
        label, = [literal(w) for f, w in refs if f['kind'] == 2 and f['offset'] == pc]
        require(label == ('bytes', expected.hex()), 'PC32 newtype name')
        require(code[length:length + 4] == struct.pack('<I', len(expected)), 'source name length')
        print('PLT32', call, 'PC32', pc, expected, 'length', len(expected))
        if separate:
            for va in ((0x45a5a50, 0x4fef040) if large else (0x45a76f0, 0x4ff0e80)):
                measure(helper, va)
            continue
        measure(helper, child, (length,) if negative else ())

        # These other callers supplied the already-matching bytes under a variant field name.
        voters, site, twin = (((0x28ebdf0, 0x28eef60), 4239, 0x25c6510) if large else
                              ((0x28f3eb0, 0x28f6cb0), 3887, 0x25c55a0))
        labels = set()
        for symbol, matches in functions.items():
            if '..VoteGlobalAction$GT$9serialize17h' not in symbol:
                continue
            for candidate, fields, *_ in matches:
                if digest(candidate) != records[voters[0]]['source_body_sha256']:
                    continue
                for start in voters:
                    require(records[start]['relocations'] == [f for f, _ in fields] and
                            image.at(start + site - 1, 1) == b'\xe8' and image.operand(start, site) == twin,
                            'variant field call')
                link, = [w for f, w in fields if f['offset'] == site and f['kind'] == 4]
                require(link[0] == 'symbol' and 'SerializeStructVariant$GT$15serialize_field17h' in link[1],
                        'variant field symbol')
                (variant, refs, *_), = functions[link[1]]
                require(digest(variant) == records[child]['source_body_sha256'] == records[twin]['source_body_sha256']
                        and [f for f, _ in refs] == records[twin]['relocations'], 'shared field body')
                labels.add(link[1])
        require(labels, 'no variant comparison')
        print('variant callers', *(hex(start) for start in voters), '->', hex(twin), *sorted(labels))


if __name__ == '__main__':
    sys.path.insert(0, str(HERE.parent))
    from rebuild import Image, NODE

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='corrected 24-unit Cargo target')
    parser.add_argument('--control', type=Path, help='landed five-byte 24-unit Cargo target')
    parser.add_argument('--separate', type=Path, help='four-unit separate-unit Cargo target')
    args = parser.parse_args()
    image = Image(NODE.read_bytes())
    print('node115', digest(image.data))
    native(image, report=True)
    if args.control:
        objects(image, args.control, True)
    if args.objects:
        objects(image, args.objects)
    if args.separate:
        objects(image, args.separate, separate=True)
