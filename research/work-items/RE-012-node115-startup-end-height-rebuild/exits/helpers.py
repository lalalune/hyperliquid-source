"""Recheck registered helper extents from the actual parent symbols in this build."""
import struct

from walk import require

FREE, FAIL, NEXT = 0x64df4a0, 0x64df830, 0x51ded00
ONCE = [0x64b6760, FAIL, 0x64dffd0]
DESTINATIONS = {
    0x5944f60: ONCE, 0x5940470: ONCE,
    0x58621b0: [0x64df720], 0x5616320: [0x64df720], 0x4f0df50: [0x64df720],
    0x5958cb0: [FREE, FREE, 0x63f0a50, 0x64df4c0],
    0x5152d00: [FREE] * 4 + [0x64a3700, FAIL, 0x64a37c0, FAIL],
    NEXT: [FREE] * 4 + [0x64a36e8, FAIL, 0x64a37a8, FAIL],
    0x582a220: [0x64e0120, 0x64b0ec0, 0x43b857, 0x64df6f0, 0x9365e2],
    0x4ece7b0: [0x64e00b8, 0x4ece3f0],
    0x524ebc0: [NEXT, FREE, NEXT], 0x5251590: [NEXT, FREE, NEXT],
}
GOT = {
    FREE: ('sdallocx', 0x635de30), FAIL: ('unwrap_failed', 0x1680c10),
    0x64dffd0: ('panic_poisoned', 0x5c9d1a0), 0x64df720: ('Formatter3pad', 0x167fa70),
    0x64df4c0: ('panic_in_cleanup', 0x1680cab), 0x64e0120: ('Display3fmt', 0x1688720),
    0x64df6f0: ('fmt5write', 0x1680500), 0x64e00b8: ('Backtrace7capture', 0x5c8afb0),
}
DIRECT = {NEXT: 'dying_next', 0x63f0a50: '_Unwind_Resume', 0x4ece3f0: 'construct'}


def compare(m, start, row, check_data):
    body = bytes.fromhex(row['body'])
    require(m.fdes[start] == start + len(body), 'helper extent')
    native = m.read(start, len(body))
    placed = bytearray(body)
    for r, dest in zip(row['relocations'], DESTINATIONS[start], strict=True):
        at, name = r['offset'], r['symbol']
        require(r['width'] == 4 and r['addend'] == -4 and placed[at:at+4] == bytes(4),
                'helper field')
        if dest in GOT:
            role, target = GOT[dest]
            require(r['kind'] == 9 and role in name and m.relative[dest] == target, 'helper slot')
            r['relative'] = target
        elif dest in DIRECT:
            require(r['kind'] == 4 and DIRECT[dest] in name, 'helper direct')
        else:
            require(r['kind'] == 2 and name == 'data', 'helper data')
            r['checked_data'] = check_data(m, dest, r)
        r['destination'] = dest
        struct.pack_into('<i', placed, at, dest - (start + at + 4))
    require(placed == native, f'helper placement {start:#x}')
    row.update(start=start, native=native.hex(), unmasked=len(body)-4*len(row['relocations']))


def helpers(folder, v, m, rows, check_data):
    funcs, data = v.LINK.load(folder)
    selected = {}
    for key, (_, _, pattern) in v.FUNCTIONS.items():
        parent, = [f for f in funcs if pattern in f[0]]
        for (offset, _, sym, _), field in zip(parent[2], rows[key]['fields'], strict=True):
            require(offset == field['object_offset'], 'parent field')
            addr = field['destination']
            if addr in DESTINATIONS:
                matches = [f for f in funcs if f[0] == sym[0].removeprefix('.text.')]
                require(matches and all(f == matches[0] for f in matches), 'ambiguous helper')
                require(selected.setdefault(addr, matches[0]) == matches[0], 'shared formatter')
            if addr == 0x64b66f8:
                for at, ref in data[sym[0]][1].items():
                    # The existing reader strips the disambiguator from table targets.
                    target = m.relative[addr + at]
                    f, = [f for f in funcs if v.LINK.name_of(f[0]) == ref['symbol']
                          and len(f[1]) == m.fdes[target] - target]
                    selected[target] = f
    require(set(selected) == set(DESTINATIONS), 'helper selection')
    result = v.LINK.describe(selected, data)
    for start, row in result.items():
        compare(m, start, row, check_data)
    return {hex(k): row for k, row in result.items()}
