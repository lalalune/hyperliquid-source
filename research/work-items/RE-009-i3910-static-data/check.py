"""RE-009 #3910. Check seven objects reached from Storage, including all pointer slots."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WORK = HERE.parent
from extract import collect, digest, require  # noqa: E402

sys.path.insert(0, str(WORK / 'RE-009-i3910-storage-reference-check'))
import refs  # noqa: E402

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LABEL = WORK / 'RE-009-node115-abci-program-label'
PROGRAM, ARGS = 0x64f0190, 0x64f01c0
TABLE = 0x648c7d0
METHODS = (0x44e5d50, 0x161be20, 0x161bd80, 0x44e5d70, 0x44e5d40)
GOT = {'handle_error': 0x64df498, 'malloc': 0x64df480, 'memcpy': 0x64df508}


def read(p):
    return json.loads(p.read_bytes())


def rip(image, pc, op):
    n = len(op) + 4
    raw = image.read(pc, n)
    require(raw.startswith(op), f'opcode at {pc:#x}')
    return pc + n + struct.unpack('<i', raw[-4:])[0]


def placed(raw, start, relocations):
    body = bytearray(raw)
    for offset, dest in relocations:
        require(0 <= offset <= len(body) - 4 and body[offset:offset+4] == bytes(4), 'object field')
        struct.pack_into('<i', body, offset, dest - (start + offset + 4))
    return bytes(body)


def program(image, obj):
    # The label initializer is the same LLVM function even when two live
    # statics and a format call are compiled in the same cdylib.
    registered = read(LABEL / 'compiled.json')['records'][0]
    body = (LABEL / 'body.bin').read_bytes()
    require(len(body) == obj['callback_size'] == 331 and digest(body) == obj['callback_sha256'],
            'different executable-name initializer')
    expected = registered['relocations']
    require(len(expected) == len(obj['calls']) == 10, 'initializer field count')
    sites = []
    for field, (pc, kind, add, symbol) in zip(expected, obj['calls']):
        require((field['offset'], field['kind'], field['addend']) == (pc, kind, add)
                and symbol in field['symbol'] and add == -4, 'initializer callee')
        sites.append((pc, int(field['target_va'], 16)))
    start = registered['start']
    require(start == 0x15689d0 and image.node.pointer[sites[0][1]] == 0x5c9a260, 'current_exe')
    require(image.read(start, len(body)) == placed(body, start, sites), 'label placement')
    return start


def arguments(image, obj):
    # Bind the argument-reading role, without assuming this particular
    # build also matches the initializer body.
    start = 0x1568de0
    require(image.elf.fdes[start]['end'] - start == 2364, 'argument initializer extent')
    ptr = image.node.pointer
    require(ptr[rip(image, 0x1568e18, b'\xff\x15')] == 0x5c9a530, 'args_os')
    require(ptr[rip(image, 0x1568e6b, b'\xff\x15')] == 0x5caa830, 'Args::next')
    require(obj['callback_size'] == 2448 and [r[-1] for r in obj['calls']] ==
            ['3env7args_os', '3envNt', '12trim_matches', '6format12format_inner'], 'probe variant')
    return start


def mixed(image, objects):
    # The worker and maintenance path load +24, then pass the LazyLock
    # itself through a different instruction. Neither address depends
    # on the bytes or dynamic records of the objects under comparison.
    rows = []
    anchors = [('PROGRAM', 0x38c451d, 0x38c4f6e, PROGRAM, program),
               ('ARGUMENTS', 0x4d98e09, 0x4d98ee8, ARGS, arguments)]
    for name, test, load, address, initializer in anchors:
        obj = objects[name]
        require(rip(image, test, b'\x8b\x05') - 24 == rip(image, load, b'\x48\x8d\x05') == address,
                'LazyLock consumer disagrees')
        raw = bytes.fromhex(obj['raw'])
        require(obj['field'] == [0, 1, 0] and len(raw) == 32 and int.from_bytes(raw[24:], 'little') == 3,
                'invalid static object')
        rows.append((address, name, raw, [initializer(image, obj)]))
    slot = objects['format']
    require((slot['operand'], slot['kind'], slot['addend']) == (38, 2, -4), 'slot format PC32')
    address = rip(image, 0x38dcd73, b'\x48\x8d\x15')
    require(address == rip(image, 0x38dce6d, b'\x48\x8d\x15') == 0x7cb39e, 'two slot uses')
    raw = bytes.fromhex(slot['raw'])
    wave = WORK / 'RE-009-node115-agy-storage-data-wave4'
    item, = (i for i in read(wave / 'records.json')['items'] if i['address'] == address)
    offset = item['offset']
    require((wave / 'compiled.bin').read_bytes()[offset:offset + item['size']] == raw and len(raw) == 6,
            'independent brace-format build')
    rows.append((address, 'slot-hex', raw, []))
    return rows


def pointer_arrays(image):
    # Entirely relocated arrays are audited separately from byte coverage.
    earlier = read(WORK / 'RE-009-i3910-storage-routing-data/windows.json')
    require(earlier['target_sha256'] == NODE, 'route proof')
    arrays = []
    pools = (WORK / 'RE-009-i3910-storage-routing-data/data.bin').read_bytes()
    for row in earlier['pointers']:
        address = int(row['address'], 16)
        targets = []
        for i, rel in enumerate(row['relocations']):
            require((rel['offset'], rel['kind'], rel['width']) == (8*i, 8, 8), 'table order')
            targets.append(rel['addend'])
        arrays.append((address, row['label'], bytes.fromhex(row['raw']), targets))
    require([a for a, *_ in arrays] == [0x6408c50, 0x6479df0, 0x64b1038], 'routing arrays')
    names = [b'Exchange', b'Rpc', b'EvmState']
    require(len(arrays[0][-1]) == len(names) and
            all(image.read(t, len(n)) == n for t, n in zip(arrays[0][-1], names)), 'shard names')
    runs = []
    for row, base in zip(arrays[1:], (0x7bd4ed, 0x936108)):
        require(row[-1] == [base + 2*i for i in range(29)], 'prefix slots')
        group, = (w for w in earlier['windows'] if w['start'] == hex(base))
        offset = group['source_offset']
        expected = pools[offset:offset + group['size']]
        run = [image.read(a, 2) for a in row[-1]]
        require(digest(expected) == group['sha256'] and b''.join(run) == expected, 'compiled prefixes')
        runs.append(run)
    require(runs[0] == runs[1] and len(set(runs[0])) == 29,
            'two independent 29-key pools')

    archive = read(WORK / 'RE-009-i3910-contract-encoder/census.json')
    require(archive['target_sha256'] == NODE and len(archive['static_bytes']) == 5, 'Bytes proof')
    for i, (address, record) in enumerate(zip(METHODS, archive['static_bytes'])):
        require(int(record['slot'], 16) == TABLE + 8*i and int(record['target'], 16) == address,
                'Bytes method order')
        raw = bytes.fromhex(record['raw'])
        fields = []
        for o, (symbol, kind, add) in record['fields'].items():
            if i == 0:
                require(int(o) == 22 and kind == 2, 'clone refers to this same table')
                dest = TABLE
            else:
                require(kind == 9, 'Bytes GOT')
                dest, = (v for k, v in GOT.items() if k in symbol)
            require(add == -4, 'method addend')
            fields.append((int(o), dest))
        require(image.read(address, len(raw)) == placed(raw, address, fields), 'Bytes method')
    arrays.append((TABLE, 'Bytes static methods', bytes(8 * len(METHODS)), list(METHODS)))
    return arrays


def verify(image, rows):
    records, binary, flips, redirects = [], bytearray(), 0, 0
    for address, label, raw, targets in rows:
        section = image.section(address)
        actual = image.read(address, len(raw))
        expected = {address + 8*i: dest for i, dest in enumerate(targets)}
        slots = {p: image.node.pointer[p] for p in range(address - 7, address + len(raw))
                 if p in image.node.pointer}

        def equal(body, bindings):
            return actual == body and slots == bindings

        require(equal(raw, expected), f'{address:#x} object or RELATIVE addends differ')
        for slot, value in expected.items():
            require(raw[slot-address:slot-address+8] == bytes(8), 'unapplied relative')
            require(not equal(raw, {**expected, slot: value + 1}), 'moved pointer')
            require(not equal(raw, {k: v for k, v in expected.items() if k != slot}), 'missing pointer')
            redirects += 2
        for i in range(len(raw)):
            broken = bytearray(raw)
            broken[i] ^= 1
            require(not equal(broken, expected), 'byte flip')
            flips += 1
        covered = len(raw) > 8 * len(targets)
        records.append(dict(address=address, label=label, size=len(raw), sha256=digest(raw), section=section,
                            offset=len(binary) if covered else None, relocations=[
                                dict(offset=k-address, width=8, kind=8, addend=v) for k, v in expected.items()]))
        if covered:
            binary.extend(raw)
    require(len(binary) == 70 and flips == 598 and redirects == 136, 'object counts')
    print('objects', len(rows), 'compiler data', len(binary), 'comparison only', flips - len(binary))
    print('corruptions rejected', flips, 'bytes and', redirects, 'redirected or omitted slots')
    return bytes(binary), records


def main():
    args = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    args.add_argument('--objects', type=Path)
    args.add_argument('--write', action='store_true')
    opt = args.parse_args()
    objects = read(HERE / 'objects.json')
    if opt.objects:
        require(collect(opt.objects) == objects, 'different compiler projection')
    target = refs.Target()
    require(hashlib.sha256(target.elf.data).hexdigest() == NODE, 'target digest')
    print('node', NODE)
    raw, rows = verify(target, mixed(target, objects) + pointer_arrays(target))
    print('program initializer 331/331; argument callback here 2448 vs 2364, no match')
    for name, data in [('cells.bin', raw), ('records.json', (json.dumps(rows, indent=2) + '\n').encode())]:
        if opt.write:
            (HERE / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + ' changed')
        print(name, digest(data))


if __name__ == '__main__':
    main()
