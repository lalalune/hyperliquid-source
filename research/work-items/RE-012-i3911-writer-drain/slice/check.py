"""Compare the shared slice failure paths of the writer, formatter and argument initializer."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
lossy = runpy.run_path('research/work-items/RE-012-i3911-writer-drain/lossy/check.py')
dirs = lossy['dirs']
Image, SHA, WORK, bp, require, dest = (
    dirs[k] for k in ('Image', 'SHA', 'WORK', 'bp', 'require', 'dest'))

BODIES = {
    0x16806d0: (1184, '19slice_error_fail_rt', 0, {
        137: 0x46e98d, 243: 0x64e0a98, 262: 0x1687590, 288: 0x44ab3c, 301: 0x64df6b8,
        374: 0x64df670, 444: 0x64df670, 647: 0x64df830, 799: 0x64e0a98, 818: 0x64e1840,
        840: 0x16891d0, 859: 0x1687590, 885: 0x44b92a, 898: 0x64df6b8, 923: 0x64e0a98,
        942: 0x64e1840, 964: 0x16891d0, 983: 0x1687590, 1009: 0x44009e, 1022: 0x64df6b8,
        1037: 0x64e0a98, 1056: 0x1687590, 1082: 0x441088, 1095: 0x64df6b8, 1110: 0x64e0a98,
        1141: 0x1687590, 1167: 0x44f39f, 1180: 0x64df6b8}),
    0x16817e0: (200, '16slice_index_fail', 0, {
        32: 0x64e0a98, 55: 0x447d95, 68: 0x64df6b8, 101: 0x64e0a98, 124: 0x43dd52,
        137: 0x64df6b8, 160: 0x64e0a98, 183: 0x445a7f, 196: 0x64df6b8}),
    0x1689420: (266, '3impyNtB9_7Display', 0, {20: 0x46ea12, 255: 0x64dfa00}),
    0x16891d0: (74, '5RangejE', 0, {17: 0x1688ef0, 35: 0x478ed3, 70: 0x1688ef0}),
    0x1688ef0: (406, '3numjNtB7_5Debug', 0, {
        42: 0x46ea12, 280: 0x455d40, 322: 0x450b60, 376: 0x4790cd, 395: 0x64dfa00}),
    0x1689b70: (153, '3fmtcNtB5_5Debug', 0, {62: 0x167d1f0}),
}


def packed(*chunks):
    return b''.join(bytes([len(s)])+s+b'\xc0' for s in chunks)+b'\0'


def extend(node):
    lossy['extend'](node)
    dirs['BODIES'].update(BODIES)
    dirs['GOT'].update({0x64e0a98: (0x1689420, '3impyNtB9_7Display'),
                        0x64e1840: (0x1689b70, '3fmtcNtB5_5Debug')})
    boundary = (b' is not a char boundary; it is inside ', b' (bytes ', b') of `', b'`')
    outside = (b' is out of bounds of `', b'`')
    start, end = b'start byte index ', b'end byte index '
    after = b' out of range for slice of length '
    constants = {
        0x46e98d: b'[...]', 0x478ed3: b'..', 0x46ea12: ''.join(f'{n:02}' for n in range(100)).encode(),
        0x44ab3c: packed(end, *outside), 0x441088: packed(start, *outside),
        0x44b92a: packed(end, *boundary), 0x44009e: packed(start, *boundary),
        0x44f39f: packed(b'begin > end (', b' > ', b') when slicing `', b'`'),
        0x447d95: packed(b'range start index ', after), 0x445a7f: packed(b'range end index ', after),
        0x43dd52: packed(b'slice index starts at ', b' but ends at ')}
    dirs['LITERALS'].update(constants)
    dirs['PC'].update({*constants, 0x1687590, 0x16891d0})


def decisions(code, failure):
    require(code[144:163] == bytes.fromhex('4883f8ff741a4885c0745b4c89f14829c1725c')
            and code[262:271] == bytes.fromhex('4889c74c89f64c89f2')
            and failure[8:13] == bytes.fromhex('4839d7763b'), 'unsigned branch chain')
    # Model only the checked guard sequence, including -1 before unsigned borrow.
    results = []
    mask = (1 << 64)-1
    for remaining in (1, 256, mask >> 1):
        for value in sorted({0, 1, remaining-1, remaining, remaining+1, mask-1, mask}):
            if value == mask:
                path = 'errno'
            elif value == 0:
                path = 'write zero'
            elif remaining-value < 0:
                start, end, length = value, remaining, remaining
                require(start > length and end == length, 'range start')
                path = 'range start'
            else:
                path = 'advance'
            results.append([remaining, value, path])
    return results


def join(node, im, pairs, parent):
    writer, = [r for r in parent if r['target'] == 0x1533d60]
    fields = {o: (kind & 0xffffffff, d) for o, kind, d in struct.iter_unpack(
        '<QQq', im.section('.rela.text'))}
    edges = []
    # The initializer remains unequal. Compare only independently decoded operands.
    for caller, length, off, delta, slot, callee in (
            (0x1533d60, 277, 273, 0, 0x64df570, 0x16817e0),
            (0x1568de0, 2364, 2173, 52, 0x64df570, 0x16817e0),
            (0x1568de0, 2364, 2237, 52, 0x64df670, 0x16806c0)):
        source = writer['source'] if caller == 0x1533d60 else pairs[caller]
        raw = node.read(caller, length)
        code = im.read(source, 277 if length == 277 else 2448)
        pos = off + delta
        require(raw[off-2:off] == code[pos-2:pos] == bytes.fromhex('ff15') and
                fields[source+pos] == (9, -4), 'call operands')
        require(dest(raw, caller, off) == slot and node.slots[slot] == callee and
                dest(code, source, pos) == pairs[slot] and im.slots[pairs[slot]] == pairs[callee],
                'shared slot')
        edges.append([caller, source, off, pos, slot, pairs[slot], callee, pairs[callee]])
    sites = []
    for off, address, file, line, column in [
            (2155, 0x6407ac8, 'core/src/slice/memchr.rs', 160, 9),
            (2167, 0x6407ae0, 'core/src/slice/memchr.rs', 132, 30),
            (2219, 0x63fe390, 'base/src/build_mode.rs', 30, 26)]:
        a, t = pairs[0x1568de0], 0x1568de0
        x = dest(node.read(t, 2364), t, off)
        y = dest(im.read(a, 2448), a, off+52)
        require(x == address and fields[a+off+52][0] == 2, 'Location operand')
        pair = []
        for img, va in ((node, x), (im, y)):
            _, n, l, c = struct.unpack('<QQII', img.read(va, 24))
            actual = img.read(img.slots[va], n).decode()
            name = file if file.startswith('base') else dirs['drop']['flush']['LIB']+file
            expected = (name, line, column)
            if img is im and file.startswith('base'):
                expected = ('base-3911/build_mode.rs', 56, 26)
            require((actual, l, c) == expected, 'Location value')
            pair.append([va, actual, l, c])
        sites.append(pair)
    branch = []
    for img, writer_va, handler in ((node, 0x1533d60, 0x16817e0),
                                    (im, writer['source'], pairs[0x16817e0])):
        code, fail = img.read(writer_va, 277), img.read(handler, 200)
        branch.append(decisions(code, fail))
        lossy['rejected'](lambda: decisions(code[:161]+b'\x76'+code[162:], fail),
                          'unsigned branch chain')
        lossy['rejected'](lambda: decisions(code, fail[:11]+b'\x72'+fail[12:]),
                          'unsigned branch chain')
    require(branch[0] == branch[1], 'boundary controls')
    return dict(edges=edges, sites=sites, cases=branch[0])


def check(node, label):
    result = lossy['env']['replay'](node, label)
    im = Image(WORK/('split-drop-report-env-'+label)/'driver')
    pairs = result['bindings']
    rows = [r for r in result['rows'] if r['target'] in BODIES]
    require(len(rows) == len(BODIES), 'bodies')
    return dict(sha=SHA, rows=rows, join=join(node, im, pairs, result['parent']),
                controls=lossy['controls'](rows))


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    require(bp.digest(node.data) == SHA, 'target')
    extend(node)
    result = check(node, 'a')
    require(result == check(node, 'b'), 'links')
    print('RE-012 #3911 node #115 Linux x86-64', SHA)
    rows = result['rows']
    for row in rows:
        metric = row['comparison']
        print(hex(row['target']), hex(row['source']), metric['bytes'], metric['raw_equal_bytes'],
              metric['equal_non_relocation_bytes'], len(row['fields']))
    print(len(rows), 'bodies', sum(len(r['fields']) for r in rows), 'fields')
    for key in ('bytes', 'raw_equal_bytes', 'equal_non_relocation_bytes', 'raw_equal'):
        print(key, sum(r['comparison'][key] for r in rows))
    print(len(result['join']['cases']), 'guard cases, rejected both branch mutations per image')
    record = HERE/'records.json'
    payload = (json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n').encode()
    if sys.argv[1:] == ['--write']:
        record.write_bytes(payload)
    require(payload == record.read_bytes(), 'records')
