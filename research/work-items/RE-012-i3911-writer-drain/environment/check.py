"""Compare both consumers of UTF-8 validation reached through the lazy cells."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
dirs = runpy.run_path(str(HERE.parent/'directory/check.py'))
Image, SHA, WORK, bp, elf, dest, require = (
    dirs[k] for k in ('Image', 'SHA', 'WORK', 'bp', 'elf', 'dest', 'require'))
BODIES = {
    0x5c9a340: (489, '3env4__var', 0, {
        62: 0x64df508, 312: 0x5c81950, 334: 0x64c2fb8, 368: 0x5c74b90, 382: 0x5c78aa0,
        439: 0x64dfca8}),
    0x5c78aa0: (173, 'run_with_cstr_allocating', 17, {
        22: 0x64df718, 53: 0x5c81950, 87: 0x64c2fb8, 124: 0x64df4a0, 161: 0x64df4a0,
        169: 0x63f0a50}),
    0x5c81950: (303, '6getenv0', 33, {
        19: 0x64ffff0, 41: 0x64ffff0, 54: 0x64ffff8, 63: 0x64ec6c8, 80: 0x64df698, 97: 0x64df480,
        120: 0x64df508, 167: 0x64ffff0, 199: 0x64ffff0, 205: 0x64ec6d0, 217: 0x64ffff0,
        223: 0x64ec5b0, 239: 0x64df498, 257: 0x64ffff0, 278: 0x63f0a50, 285: 0x64ffff0,
        291: 0x64ec5b0, 299: 0x64df4c0}),
    0x5c844a0: (405, '14read_contended', 0, {
        75: 0x64e06b8, 82: 0x64dffc8, 383: 0x9493b8, 390: 0x64c3398, 401: 0x64df6b8}),
    0x5c847a0: (215, '22wake_writer_or_readers', 0, {
        129: 0x64e06b8, 179: 0x64e06b8, 193: 0x9493dc, 200: 0x64c33b0, 211: 0x64df730}),
    0x5c9a530: (473, '7args_os', 26, {
        20: 0x6500008, 46: 0x6500000, 71: 0x64df498, 141: 0x64df480, 169: 0x64df498,
        280: 0x64df698, 297: 0x64df480, 320: 0x64df508, 358: 0x64eb000, 408: 0x64df498,
        432: 0x64df4a0, 441: 0x5c73990, 449: 0x63f0a50, 461: 0x5c73990, 469: 0x63f0a50}),
    0x5c73990: (134, '8OsString', 0, {
        37: 0x64df4a0, 115: 0x64df4a0}),
    0x5c8b150: (103, '8OsString', 0, {
        59: 0x5c8b9f0, 99: 0x64df498}),
    0x5caa830: (204, '4ArgsNtNt', 15, {
        79: 0x64dfca8, 137: 0x949294, 144: 0x64c3290, 151: 0x64c3240, 166: 0x64df6a0,
        192: 0x64df4a0, 200: 0x63f0a50}),
    0x5c74d40: (21, '8OsString', 0, {
        16: 0x64df4a0}),
    0x5ca8b80: (32, '8OsString', 0, {
        22: 0x64e1f58}),
}
dirs['BODIES'].update(BODIES)
dirs['GOT'].update({0x64ec6d0: (0x5c844a0, '14read_contended'),
                    0x64ec5b0: (0x5c847a0, '22wake_writer_or_readers'),
                    0x64eb000: (0x5c8b150, '8OsString'),
                    0x64e1f58: (0x1686e50, '5lossy')})
dirs['IMPORTS'].update({0x64df698: 'strlen', 0x64ec6c8: 'getenv'})
dirs['SITES'].update({0x64c3240: (864, 51), 0x64c33b0: (270, 9), 0x64c3398: (143, 13)})
dirs['LITERALS'].update({0x949294: b'called `Result::unwrap()` on an `Err` value',
                         0x9493b8: b'too many active read locks on RwLock',
                         0x9493dc: b'assertion failed: is_unlocked(state)'})
dirs['PC'].update({*dirs['SITES'], *dirs['LITERALS'], 0x64c3290, 0x64ffff0,
                   0x64ffff8, 0x6500000, 0x6500008})


def replay(node, suffix):
    calls = []

    def initializer_edges(node, im, mapping, bind, rel):
        t = 0x1568de0
        a = mapping[t]
        raw = node.read(t, 2364)
        code = im.read(a, 2448)
        for off, pos, slot, native in [(58, 45, 0x64e1290, 0x5c9a530),
                                       (141, 109, 0x64e1298, 0x5caa830)]:
            y = dest(code, a, pos)
            require(raw[off-2:off] == code[pos-2:pos] == b'\xff\x15'
                    and dest(raw, t, off) == slot and node.slots[slot] == native
                    and [(kind, d) for p, kind, _, d in rel if p == a+pos] == [(9, -4)],
                    'iterator edge')
            bind(slot, y)
            bind(native, im.slots[y])
            calls.append(dict(target_offset=off, source_offset=pos, target_slot=slot, source_slot=y,
                              target=native, source=im.slots[y], kind=9, addend=-4))

    result = dirs['compare'](node, 'env-'+suffix, initializer_edges)
    result['initializer']['calls'] = calls
    require(len(calls) == 2, 'both argument helpers')
    pairs = result['bindings']
    require(pairs[0x64ffff8] == pairs[0x64ffff0]+8 and pairs[0x6500008] == pairs[0x6500000]+8,
            'BSS pairs')
    return result


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    require(bp.digest(node.data) == SHA, 'digest')
    print('RE-012 #3911 Linux x86-64 node #115', SHA)
    result = replay(node, 'a')
    require(replay(node, 'b') == result, 'both links')
    rows = [row for row in result['rows'] if row['target'] in BODIES]
    for row in rows:
        metric = row['comparison']
        print(hex(row['target']), hex(row['source']), metric['bytes'], metric['raw_equal_bytes'],
              metric['equal_non_relocation_bytes'], len(row['fields']))
    print(len(rows), 'bodies', sum(len(row['fields']) for row in rows), 'fields')
    for k in ('bytes', 'raw_equal_bytes', 'equal_non_relocation_bytes', 'raw_equal'):
        print(k, sum(row['comparison'][k] for row in rows))
    controls = {}
    for label, spec in [('low', [(0x5c9a340, '3env4__var', 519), (0x5caa830, '4ArgsNtNt', 214)]),
                        ('shallow', [(0x4776230, '11collect_seq', 1623)]),
                        ('deep', [(0x15b6b70, '11OpenOptions4open', 86)])]:
        image = Image(WORK/('split-drop-report-env-'+label)/'driver')
        symbols = elf['symtab'](image.data, image.secs)
        controls[label] = []
        for t, hint, expected in spec:
            (name, va, size), = [(s, a, n) for s, k, _, a, n in symbols
                                 if k == 2 and hint in s and (hint != '11collect_seq' or n > 500)]
            length = node.fdes[t]['end']-t
            require(image.fdes[va]['end']-va == size == expected != length, 'control extent')
            controls[label].append(dict(target=t, source=va, symbol=name,
                target_hex=node.read(t, length).hex(), source_hex=image.read(va, size).hex(),
                source_cfi=dirs['cfi'](image, va), target_cfi=dirs['cfi'](node, t)))
            print('excluded', label, hex(t), size, 'vs', length)
    result['controls'] = controls
    path = HERE/'records.json'
    payload = (json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(payload)
    require(payload == path.read_bytes(), 'records')
