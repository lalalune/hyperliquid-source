"""One independently compiled synchronous channel receive, node #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
w = runpy.run_path(str(HERE.parent / 'RE-012-i3911-b-write-sampling/verify.py'))
Image, elf, bp, SHA = w['Image'], w['elf'], w['bp'], w['SHA']
require = bp.require
START, END = 0x5ab6df0, 0x5ab72b5
GOT = {
    0x64e0510: (0x5ca0d20, 'linux_like8register'),
    0x64e0518: (0x5ce91b0, 'AtomicWaker15register_by_ref'),
    0x64e0520: (0x5cf3b90, 'context5defer'),
    0x64e02e8: (0x5c9b050, 'process5abort'),
    0x64df770: (0x1680bd0, 'expect_failed'),
    0x64df6a0: (0x1680c30, 'unwrap_failed'),
    0x64e1368: (0x1681e60, 'panic_const_async_fn_resumed'),
    0x64e0528: (0x5cf2ff0, 'RestoreOnPending'),
    0x64e13b0: (0x5cf3190, 'ResetGuard'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
}
FUNCTIONS = {
    0x5cdf410: 'eager7destroy',
    0x4e39140: 'eager7destroy',
    0x581a100: 'mpsc4list11Rx$LT$T$GT$3pop',
    0x5cfdb90: 'park5Inner4park',
    0x5cdf300: 'get_or_init_slow',
    0x5cfd5e0: 'park10drop_waker',
}
WAKER = [(0x5cfdce0, 'park5clone'), (0x5cfd8c0, 'park4wake'),
         (0x5cfd600, 'park11wake_by_ref'), (0x5cfd5e0, 'park10drop_waker')]
SITES = {
    0x64bb1d0: ('src/channel.rs', 117, 30),
    0x64c6648: ('src/task/coop/mod.rs', 397, 13),
    0x64b9528: ('src/sync/mpsc/unbounded.rs', 167, 47),
    0x64c6ee0: ('src/runtime/park.rs', 258, 14),
}
LITERALS = {0x93bcc0: 184, 0x93a9f7: 43, 0x94dc09: 43}
DEBUG = {0x64b8378, 0x64c6e60}
PARK = 0x64c6ef8


def location(im, addr, expected):
    size, line, col = struct.unpack('<QII', im.read(addr+8, 16))
    path = im.read(im.slots[addr], size)
    require(path.endswith(expected[0].encode()) and (line, col) == expected[1:], 'source site')
    return dict(suffix=expected[0], line=line, column=col, path_sha256=bp.digest(path))


def table(node, rust, symbols, n, b):
    methods = WAKER
    if n in DEBUG:
        for image, addr in [(node, n), (rust, b)]:
            require(image.read(addr, 24) == struct.pack('<QQQ', 0, 0, 1)
                    and all(addr+j not in image.slots for j in (0, 8, 16)), 'debug layout')
        n, b = n+24, b+24
        methods = [(0x5ca9930, 'AccessError')]
    out = []
    for j, (dest, name) in enumerate(methods):
        v = rust.slots[b+j*8]
        require(node.slots[n+j*8] == dest and name in symbols[v][0], 'vtable method')
        out.append(dict(target=dest, source=v, method=name))
    return out


def binding(node, rust, symbols, k, n, b):
    if k == 9:
        expected, role = GOT[n]
        require(node.slots[n] == expected, 'wrong GOT destination')
        n, b = expected, rust.slots[b]
    elif n in FUNCTIONS:
        role = FUNCTIONS[n]
    elif n == 0x63f0a50:
        return dict(role='_Unwind_Resume', node_slot=node.unwind(n), rust_slot=rust.unwind(b))
    elif n in SITES:
        site = SITES[n]
        other = ('src/channel.rs', 75, 31) if n == 0x64bb1d0 else site
        return dict(role='Location', target=location(node, n, site),
                    source=location(rust, b, other), identical=False)
    elif n in LITERALS:
        length = LITERALS[n]
        data = rust.read(b, length)
        require(data == node.read(n, length), 'panic literal')
        return dict(role='message', length=length, sha256=bp.digest(data))
    else:
        require(n in DEBUG or n == PARK, 'unbound reference')
        return dict(role='RawWaker' if n == PARK else 'Debug', methods=table(node, rust, symbols, n, b))
    name, size = symbols[b]
    require(role in name, 'wrong Rust helper')
    return dict(role=role, target=n, source=b, target_size=node.fdes[n]['end']-n,
                source_size=size, symbol=name)


def read_object(directory, symbol):
    path, = directory.glob('deps/heap_poll-*.heap_poll.*-cgu.0.rcgu.o')
    obj = path.read_bytes()
    secs = elf['sections'](obj)

    def section(name):
        s = secs[name + symbol]
        return obj[s['offset']:s['offset']+s['size']]

    body = section('.text.')
    rows = elf['symtab'](obj, secs)
    require([(a, size) for n, k, _, a, size in rows if n == symbol and k == 2] ==
            [(0, len(body))], 'object function extent')
    fields = []
    for off, info, add in struct.iter_unpack('<QQq', section('.rela.text.')):
        k = info & 0xffffffff
        require(body[off:off+4] == bytes(4), 'filled object relocation')
        row = dict(offset=off, kind=k, addend=add)
        if k == 22:
            row['relaxation'] = 'gottpoff-ie-le'
        fields.append(row)
    return body, fields


def compare(directory):
    node = Image(ROOT / 'artifacts/node/115/hl-node')
    require(bp.digest(node.data) == SHA and node.fdes[START]['end'] == END, 'node #115 extent')
    call = node.read(0x5a6e328, 5)
    require(call[0] == 0xe8 and w['destination'](call, 0x5a6e328, 1) == START, 'replay caller')
    rust = Image(directory / 'heap-poll')
    rows = elf['symtab'](rust.data, rust.secs)
    symbols = {a: (n, size) for n, k, _, a, size in rows if k == 2 and size}
    va, = [a for a, (name, _) in symbols.items() if '13blocking_recv17h' in name]
    name, size = symbols[va]
    require('net_utils7channel' in name and size == END-START == rust.fdes[va]['end']-va,
            'linked function extent')
    obj, fields = read_object(directory, name)
    native, linked = node.read(START, size), rust.read(va, size)
    result = bp.compare(obj, native, fields)
    require(result['relocation_qualified'] and bp.compare(obj, linked, fields)['relocation_qualified'],
            'non-relocation difference')
    links = [(a-va, i & 0xffffffff, rows[i >> 32][0]) for a, i, _ in
             struct.iter_unpack('<QQq', rust.section('.rela.text')) if va <= a < va+size]
    require(len(links) == len(fields) == 47, 'relocation count')
    refs, pairs, tls = [], {}, {}
    for (off, k, sym), field in zip(links, fields):
        require((off, k) == (field['offset'], field['kind']), 'link field')
        if k in (22, 23):
            role = 'CONTEXT' if k == 22 else 'CURRENT_PARKER'
            add = 0 if k == 22 else field['addend']
            bases = tuple(struct.unpack_from('<i', code, off)[0]-add for code in (native, linked))
            require(role in sym and tls.setdefault(role, bases) == bases and
                    bases[0] == (-0x1130 if k == 22 else -0x418), 'TLS base')
            refs.append(dict(offset=off, role=role, bases=bases, member=add))
            continue
        n = w['destination'](native, START, off)
        b = w['destination'](linked, va, off)
        require(pairs.setdefault(n, b) == b, 'inconsistent referent')
        refs.append(dict(offset=off, node_va=n, rust_va=b, **binding(node, rust, symbols, k, n, b)))
    require(set(pairs) == GOT.keys() | FUNCTIONS.keys() | SITES.keys() | LITERALS.keys()
            | DEBUG | {PARK, 0x63f0a50} and len(set(pairs.values())) == len(pairs), 'referent census')
    sites = node.sites(START)
    require(sites == rust.sites(va), 'LSDA rows')
    return dict(target_sha256=SHA, start=START, end=END, target_body_sha256=bp.digest(native),
                source_va=va, symbol=name, source_body_sha256=bp.digest(obj),
                linked_sha256=bp.digest(linked), linked_raw=bp.compare(linked, native, []),
                relocations=fields, bindings=refs, call_sites=sites, comparison=result), obj, linked


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    record, obj, linked = compare(args.release)
    for name, data in [('records.json', json.dumps(record, indent=2)),
                       ('rebuilt.hex', obj.hex()), ('linked.hex', linked.hex())]:
        if args.write:
            (HERE / name).write_text(data + '\n', encoding="utf-8")
        else:
            require((HERE / name).read_text(encoding="utf-8") == data + '\n', name + ' differs')
    result = record['comparison']
    print(hex(START), 'extent', len(obj), 'raw object', result['raw_equal_bytes'],
          'raw linked', record['linked_raw']['raw_equal_bytes'], 'outside relocation fields',
          result['equal_non_relocation_bytes'], 'LSDA rows', len(record['call_sites']))
