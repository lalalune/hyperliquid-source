"""Supplied #115 destinations, corroborated by roles in each linked ELF."""
import json
import struct

from elf_records import location
from machine import BASE, INIT, LOC, MUT, ONCE, SHIM, SLOT, STATE, VTABLE, check, i32, relative
from registration import ARC, CTOR, DROP, GLUE1, GLUE2, SLOW, STRICT
from source import GETTER, POISON

FREE, RESUME, CLEANUP, UNREGISTER = 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x64e10a0
ROLES = {
    # Link-time addresses of helpers or imports are supplied, not discovered by this match.
    SLOT: (ONCE, 'Once4call'), 0x64df6b8: (0x1680e80, 'panic_fmt'),
    0x64df830: (0x1680c10, 'unwrap_failed'), 0x64dffd0: (POISON, 'panic_poisoned'),
    0x64e1290: (0x5c9a530, 'args_os'), FREE: (0x635de30, '_rjem_sdallocx'),
    0x64e1298: (0x5caa830, 'Iterator4next'), 0x64df6e8: (0x141e3a0, 'format_inner'),
    0x64df480: (0x6355830, '_rjem_malloc'), 0x64e12a0: (0x1681990, 'memrchr'),
    0x64df498: (0x141e264, 'handle_error'), 0x64df570: (0x16817e0, 'slice_index_fail'),
    0x64df730: (0x1680e60, 'panicking5panic'), 0x64df670: (0x16806c0, 'slice_error_fail'),
    CLEANUP: (0x1680cab, 'panic_in_cleanup'), 0x64e11e0: (STRICT, 'Registration6strict'),
    0x64df490: (0x141e251, 'handle_alloc_error'), UNREGISTER: (DROP, 'Registration$u20$as')
}
DIRECT = {0x150caf0: 'trim_matches', 0x155c6e0: 'Display3fmt', 0x15ebba0: 'Display$GT$3fmt',
          0x156b230: 'simd_contains', 0x153e560: 'IntoIter', 0x1696190: 'Display3fmt',
          0x1696870: 'simd_contains', ARC: 'ArcInner', GLUE1: 'registration..Registration',
          GLUE2: 'registration..Registration'}
IMPORTS = {0x64e06b8: 'syscall', 0x64dffc8: '__errno_location', 0x64df508: 'memcpy'}
LOCATIONS = {LOC, 0x63fe330, 0x64c3a58, 0x6407ac8, 0x6407ae0, 0x63fe3a8, 0x63fe390, 0x6408bd0}
DATA = {0x949565: b'Once instance has previously been poisoned',
        0x949c9e: b'LazyLock instance has previously been poisoned', 0x444a44: b'\xc0\x01 \xc0\0',
        0x4676f3: b'cham/', 0x451b60: b'/' * 16, 0x451b70: b'm' * 16,
        0x4676f8: b"assertion failed: !arg.ends_with('/')", 0x447e28: b'\x17OwnedDbDir invalid dir \xc0\0',
        0x47b3d9: b'heckpoint', 0x4566b0: b'c' * 16, 0x452340: b't' * 16, 0x47b3e2: b'OwnedDbDir'}
TABLE = 0x947eac


def anchors(work):
    def load(packet, filename='records.json'):
        return json.loads((work / ('RE-009-' + packet) / filename).read_bytes())

    # The earlier force comparison establishes the first five relocation layouts.
    bodies = load('i3910-arguments-force', 'compiler.json')['gate']['bodies']
    out = {}

    def ordered(a, fields, destinations):
        check(len(fields) == len(destinations), 'field count')
        out[a] = [(off, k, addr) for (off, k), addr in zip(fields, destinations)]

    for a, addresses in [
        (GETTER, [STATE, BASE+8, BASE+16, BASE, STATE, VTABLE, LOC, SLOT, BASE+8, BASE+16]),
        (ONCE, [0x64e06b8, 0x64dffc8, 0x64e06b8, TABLE, 0x64e06b8, 0x64dffc8,
                0x949565, 0x64df6b8, 0x64e06b8, RESUME]),
        (MUT, [0x63fe330, 0x64df830, 0x64dffd0]),
        (SHIM, [0x63fe330, 0x64df830, 0x64dffd0]),
        (POISON, [0x949c9e, 0x64c3a58, 0x64df6b8])]:
        ordered(a, bodies[hex(a)]['fields'], addresses)
    out[INIT] = [(r['offset'], r['kind'], r['destination']) for r in
                 load('i3910-arguments-proof')['fields']]
    ctor = load('node115-owned-dir-lifetime')['records'][0]
    check(ctor['start'] == CTOR, 'constructor anchor')
    dest = {b['offset']: int(b['destination'], 16) for b in ctor['bindings']}
    out[CTOR] = [(r['offset'], r['kind'], dest[r['offset']]) for r in ctor['relocations']]
    arc = load('i3910-storage-owned-dir-arc-drop')['window']
    check(arc['start'] == ARC, 'ArcInner anchor')
    cells = {14: STATE, 98: BASE, 117: STATE}
    out[ARC] = [(r['offset'], r['kind'], int(r['placed_target'], 16) if r['placed'] else cells[r['offset']])
                for r in arc['relocations']]
    # The last-strong path has two extra deallocations for the weak counter.
    out[SLOW] = [(14, 2, STATE), (39, 9, FREE), (52, 9, UNREGISTER), (72, 9, FREE), (110, 9, FREE),
                 (127, 2, BASE), (146, 2, STATE), (153, 2, VTABLE), (160, 2, LOC), (176, 9, SLOT),
                 (205, 9, FREE), (214, 4, GLUE2), (222, 9, CLEANUP), (245, 9, FREE), (274, 9, FREE),
                 (282, 4, RESUME)]
    for a in (GLUE1, GLUE2):
        out[a] = [(9, 9, UNREGISTER), (36, 9, FREE), (67, 9, FREE), (75, 4, RESUME)]
    check(len(out) == 11 and sum(map(len, out.values())) == 156, 'anchor dimensions')
    return out


def offsets(addr, raw, fields):
    return [(off, kind, addr + off + 4 + i32(raw, off)) for off, kind in fields]


def placed(row, a, anchors):
    raw = bytearray.fromhex(row['raw'])
    check(row['fields'] == [[off, k] for off, k, _ in anchors], 'unapproved field or kind')
    for off, _, dest in anchors:
        struct.pack_into('<i', raw, off, dest - (a + off + 4))
    return bytes(raw)


def cases(img, table, once):
    # Four slots in the non-force Once jump table are relative to its base.
    return [table + d - once for d in struct.unpack('<iiii', img.read(table, 16))]


def resolve(img, symbols, addrs, dest, actual, source, once):
    """Demand real data, names and repeated edges. No helper-body identity is assumed."""
    if dest in ROLES:
        ptr, symbol = ROLES[dest]
        callee = relative(img, actual)
        check(any(symbol in s for s in symbols[callee]), 'helper symbol ' + symbol)
        if ptr in addrs:
            check(addrs[ptr] == callee, 'wrong helper instance')
        return symbol
    if dest in DIRECT:
        symbol = DIRECT[dest]
        check(any(symbol in s for s in symbols[actual]), 'direct helper ' + symbol)
        if dest in addrs:
            check(addrs[dest] == actual, 'wrong direct instance')
        return symbol
    if dest in IMPORTS:
        check(img.dynamic[actual] == (6, 0, IMPORTS[dest]), 'linked import')
        return IMPORTS[dest]
    if dest in LOCATIONS:
        check(location(img, actual) == location(source, dest), 'file and line mismatch ' + hex(dest))
        return 'Location'
    if dest in DATA:
        check(img.read(actual, len(DATA[dest])) == DATA[dest], 'linked literal ' + hex(dest))
        return 'data'
    if dest == TABLE:
        check(cases(img, actual, once) == [282, 342, 471, 306], 'linked Once jump table')
        return 'Once jump table'
    if dest == RESUME:
        check(actual == img.plt_slot('_Unwind_Resume')[0], 'linked PLT')
        return '_Unwind_Resume'
    check(dest in (BASE, BASE + 8, BASE + 16, STATE, VTABLE) and addrs[dest] == actual, 'Once input')
    return 'cell' if dest != VTABLE else 'vtable'


def check_target(img):
    for slot, (callee, _) in ROLES.items():
        check(relative(img, slot) == callee, 'target callee')
    for slot, symbol in IMPORTS.items():
        check(img.dynamic[slot] == (6, 0, symbol), 'target import')
    for addr, literal in DATA.items():
        check(img.read(addr, len(literal)) == literal, 'target literal')
    check(cases(img, TABLE, ONCE) == [282, 342, 471, 306], 'Once jump table')
