#!/usr/bin/env python3
"""The last two data items named by transport functions of node #115: verify.py [--self-test] [--rebuild] [--write]

0x64377f0, a panic Location of the bincode fork, is compiled by sources.py of RE-005-i3907-serialization-diagnostic-objects.
0x64c6ef8, the vtable of tokio's parker, holds only pointers and is compared entry by entry, as in
RE-009-node115-storage-4of4-dec24-pointer-tables. Nothing compiled is linked or run; the node is only parsed.
"""
from concurrent.futures import ThreadPoolExecutor
import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
WI = HERE.parent


def load(packet, name):
    spec = importlib.util.spec_from_file_location(packet.replace('-', '_'), WI / packet / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tables = load('RE-009-node115-storage-4of4-dec24-pointer-tables', 'verify.py')
closure, data, require = tables.closure, tables.data, tables.require
LOCATION, VTABLE, RECEIVE = 0x64377f0, 0x64c6ef8, 0x5ab6df0
tables.TABLES = (VTABLE,)
# Every lea of the Location in a transport function: function -> offsets of the operand.
USES = {0x26fe940: (0x1d9, 0x80c, 0x827), 0x26ff210: (0x160, 0x56d, 0x588), 0x26ff830: (0x739, 0x754, 0x763),
        0x2700010: (0x555, 0x56e), 0x27005e0: (0x180, 0x61d, 0x638)}


def location(out):
    sources = load('RE-005-i3907-serialization-diagnostic-objects', 'sources.py')
    row, = sources.operations(out, True)['consumed']['records']
    return {k: row[k] for k in ('raw', 'path', 'line', 'column', 'panic')}


def vtable(out):
    (out / 'home').mkdir()
    env = dict(closure.environment(out / 'home'), RUSTFLAGS='-Csave-temps')
    deps = closure.cargo(WI / 'RE-012-i3911-b-blocking-recv', out / 'target', env)
    blobs = [p.read_bytes() for p in sorted(deps.rglob('*.o')) if 'no-opt' not in p.name]
    build = tables.placer.Build([b for b in blobs if b[:4] == b'\x7fELF'], tables.placer.library())
    return tables.compiled(data.Image(), build, (RECEIVE,))[VTABLE]


def rebuild():
    (closure.ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=closure.ROOT / 'work') as tmp, ThreadPoolExecutor(4) as pool:
        jobs = []
        for turn in 'ab':
            for make in (location, vtable):
                out = Path(tmp) / f'{make.__name__}-{turn}'
                out.mkdir()
                jobs.append(pool.submit(make, out))
        a, b, c, d = (j.result() for j in jobs)
    require((a, b) == (c, d), 'the two builds differ')
    print('both sources built twice, registry-free, empty CARGO_HOME: items identical')
    return {'location': dict(a, address=hex(LOCATION)), 'vtable': b}


def check(image, rows, compiled, uses=USES):
    """Raise ValueError unless both items are what #115 has at the address that its functions load."""
    row = rows['location']
    raw, path = bytes.fromhex(row['raw']), row['path'].encode()
    require(int(row['address'], 16) == LOCATION and compiled == raw and len(raw) == 24, 'Location record')
    require(struct.unpack('<QQII', raw) == (0, len(path), row['line'], row['column']), 'Location fields')
    require(image.section(LOCATION, 24) == '.data.rel.ro' and image.read(LOCATION, 24) == raw, 'Location bytes')
    slots = [at for at in range(LOCATION, LOCATION + 24) if at in image.pointer]
    require(slots == [LOCATION], 'Location pointers')
    to = image.pointer[LOCATION]
    require(image.section(to, len(path)) == '.rodata' and image.read(to, len(path)) == path, 'Location path')
    require(row['relocations'] == [{'offset': 0, 'kind': 8, 'width': 8, 'addend': to}], 'recorded relocation')
    for start, fields in uses.items():
        for field in fields:
            code = image.target.body(start, field + 4)
            require(code[field - 3:field] == b'\x48\x8d\x3d' and
                    start + field + 4 + struct.unpack_from('<i', code, field)[0] == LOCATION, f'{start:#x}+{field:#x}: use')
    tables.check(image, [rows['vtable']])


def controls(image, rows, compiled):
    def flip(at):
        def damage(r, c):
            raw = bytearray.fromhex(r['location']['raw'])
            raw[at] ^= 1
            r['location']['raw'] = raw.hex()
            return bytes(raw)
        return damage

    def change(where, **fields):
        return lambda r, c: r[where].update(fields)

    def entry(i, **fields):
        return lambda r, c: r['vtable']['entries'][i].update(fields)

    def swap(r, c):
        e = r['vtable']['entries']
        e[1], e[2] = e[2], e[1]

    def code(r, c):
        e = r['vtable']['entries'][3]
        e['masked'] = '%02x' % (int(e['masked'][:2], 16) ^ 1) + e['masked'][2:]
    cases = {'pointer bit': flip(0), 'length bit': flip(8), 'line bit': flip(16), 'column bit': flip(20),
             'compiled.bin bit': lambda r, c: bytes([c[0] ^ 1]) + c[1:], 'path': change('location', path=rows['location']['path'][:-1] + 'r'),
             'address': change('location', address=hex(LOCATION + 24)),
             'relocation addend bit': lambda r, c: r['location']['relocations'][0].update(addend=image.pointer[LOCATION] ^ 1),
             'two functions swapped': swap, 'function size': entry(0, bytes=21), 'function code bit': code,
             'one entry more': lambda r, c: r['vtable']['entries'].append(r['vtable']['entries'][0])}
    for name, damage in cases.items():
        bad = copy.deepcopy(rows)
        body = damage(bad, compiled) or compiled
        try:
            check(image, bad, body)
        except ValueError as error:
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')
    try:
        check(image, rows, compiled, {0x26fe940: (0x1da,)})
    except ValueError as error:
        print(f'control rejected: use one byte late ({error})')
    else:
        raise SystemExit('control accepted: use one byte late')


def main():
    path, image = HERE / 'records.json', data.Image()
    if {'--rebuild', '--write'} & set(sys.argv):
        rows = rebuild()
        # The path's address is the only value read from #115; check() compares the text there with the compiled path.
        rows['location']['relocations'] = [{'offset': 0, 'kind': 8, 'width': 8, 'addend': image.pointer[LOCATION]}]
        if '--write' in sys.argv:
            path.write_text(json.dumps(rows, indent=1, sort_keys=True) + '\n')
            (HERE / 'compiled.bin').write_bytes(bytes.fromhex(rows['location']['raw']))
        require(json.loads(path.read_text()) == rows, 'rebuilt items differ from records.json')
        print('rebuilt items equal records.json')
    rows, compiled = json.loads(path.read_text()), (HERE / 'compiled.bin').read_bytes()
    check(image, rows, compiled)
    row = rows['location']
    print(f"{LOCATION:#x}: Location {row['path']}:{row['line']}:{row['column']}, 24 bytes equal #115; "
          f"{sum(map(len, USES.values()))} uses in {len(USES)} functions")
    print(f"{VTABLE:#x}: {len(rows['vtable']['entries'])} entries, each names in #115 what the compiled one names")
    if '--self-test' in sys.argv:
        controls(image, rows, compiled)


if __name__ == '__main__':
    main()
