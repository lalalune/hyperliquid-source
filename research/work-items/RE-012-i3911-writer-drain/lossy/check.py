"""Follow the OsString error vtable in both offline delay-writer links."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
env = runpy.run_path(str(HERE.parent/'environment/check.py'))
dirs = env['dirs']
Image, SHA, WORK, bp, require, decode = (
    dirs[k] for k in ('Image', 'SHA', 'WORK', 'bp', 'require', 'decode'))

# Dependency comparisons only, reached from the recorded argument failure.
BODIES = {
    0x1687260: (16, '5DebugEL_', 0, {}),
    0x1687590: (19, '7Display3fmt', 0, {15: 0x64df720}),
    0x1680e80: (44, '9panic_fmt', 0, {40: 0x64e1f30}),
    0x1686e50: (1028, '5lossyNtB5_5Debug', 0, {
        89: 0x64df648, 350: 0x167d1f0, 793: 0x64e1f60, 849: 0x478ed8, 859: 0x64df6f0,
        892: 0x64df648, 948: 0x6407f60, 963: 0x64df670, 1004: 0x6407f78, 1024: 0x64df670}),
    0x1687c30: (397, '10Utf8Chunks', 0, {27: 0x46ebe7, 34: 0x4376fd}),
    0x167d1f0: (575, '16escape_debug_ext', 0, {
        21: 0x46d6cc, 86: 0x64e1ea0, 142: 0x455d40, 357: 0x64e1ea8, 419: 0x455d40}),
    0x16896f0: (96, '8UpperHex3fmt', 0, {17: 0x450b60, 67: 0x4790cd, 86: 0x64dfa00}),
    0x1680500: (448, '3fmt5write', 0, {}),
    0x16806c0: (10, '16slice_error_fail', 0, {6: 0x64e1f00}),
    0x1682bf0: (249, '15grapheme_extend11lookup_slow', 0, {26: 0x4785e4, 203: 0x46e142}),
    0x1681aa0: (692, '12is_printable', 0, {
        53: 0x46f00f, 60: 0x46f05b, 202: 0x46ece7, 209: 0x46ed43, 461: 0x46f177,
        556: 0x46ee17, 640: 0x6407af8, 654: 0x64df570, 661: 0x6407af8, 675: 0x64df570,
        682: 0x6407b10, 688: 0x64df830}),
    0x167e9d0: (1265, '12pad_integral', 0, {
        138: 0x1686260, 235: 0x64e1ee0, 290: 0x455d90, 316: 0x455ff0,
        893: 0x46d76c, 981: 0x1686260, 1144: 0x1686260}),
    0x167fa70: (1065, '9Formatter3pad', 0, {
        189: 0x64e1ee0, 267: 0x455d90, 293: 0x455ff0, 852: 0x46d78c}),
    0x1686260: (84, '12write_prefix', 0, {}),
    0x1681020: (1464, '14do_count_chars', 0, {
        108: 0x455d90, 116: 0x455ff0, 246: 0x455d90, 254: 0x455ff0, 594: 0x451220}),
}
SITES = {0x6407f60: ('str/lossy.rs', 139, 35), 0x6407f78: ('str/lossy.rs', 132, 43),
         0x6407af8: ('unicode/printable.rs', 10, 43), 0x6407b10: ('unicode/printable.rs', 26, 54)}
TABLES = {0x4785e4: 132, 0x46e142: 767, 0x46f00f: 76, 0x46f05b: 284, 0x46ece7: 92,
          0x46ed43: 212, 0x46f177: 292, 0x46ee17: 504}
SWITCH = {0x46d6cc: 40, 0x46d76c: 4, 0x46d78c: 4}


def extend(node):
    dirs['BODIES'].update(BODIES)
    dirs['GOT'].update({0x64e1f30: (0x5c826c0, '17rust_begin_unwind'),
                        0x64e1f00: (0x16806d0, '19slice_error_fail_rt'),
                        0x64df570: (0x16817e0, '16slice_index_fail')})
    for slot, va in [(0x64df648, 0x1687c30), (0x64e1f60, 0x16896f0), (0x64df6f0, 0x1680500),
                     (0x64df670, 0x16806c0), (0x64e1ea0, 0x1682bf0), (0x64e1ea8, 0x1681aa0),
                     (0x64dfa00, 0x167e9d0), (0x64df720, 0x167fa70), (0x64e1ee0, 0x1681020)]:
        dirs['GOT'][slot] = (va, BODIES[va][1])
    dirs['JUMPS'].update(SWITCH)
    literals = {0x478ed8: bytes.fromhex('025c78c320000069020000'), 0x4376fd: b'\0',
                0x455d40: b'0123456789abcdef', 0x450b60: b'0123456789ABCDEF', 0x4790cd: b'0x',
                0x455d90: b'\xbf\xbf'+bytes(14), 0x455ff0: struct.pack('<QQ', 1, 1),
                0x451220: b'\1'*16}
    # Compare data reached by independently decoded PC32 fields in the two images.
    for address, length in TABLES.items():
        literals[address] = node.read(address, length)
    for address, (file, line, col) in SITES.items():
        path = (dirs['drop']['flush']['LIB']+'core/src/'+file).encode()
        literals[address] = struct.pack('<QQII', 0, len(path), line, col)
    dirs['LITERALS'].update(literals)
    dirs['PC'].update({*literals, *SWITCH})


def rejected(call, reason):
    try:
        call()
    except ValueError as failure:
        require(str(failure) == reason, 'unrelated rejection')
    else:
        raise ValueError('control accepted: '+reason)


def route(img, get, display, debug, method_offset):
    # Unwrap keeps the two words of the trait object together. The second
    # callback receives their address and loads a method from the second word.
    owner = get(0x1680c30)
    code = img.read(owner, 82)
    target = lambda off: dirs['dest'](code, owner, off)
    table = get(0x64c3290)
    method = img.slots[table+method_offset]
    require(target(35) == display and target(54) == debug, 'callback order')
    require(img.read(target(65), 6) == b'\xc0\x02: \xc0\0', 'unwrap template')
    require(img.read(debug, 16).hex() == '488b07488b4f08488b49184889c7ffe1', 'Debug dispatch')
    require(method == get(0x5ca8b80) and img.slots[table] == get(0x5c74d40), 'method')
    slot = dirs['dest'](img.read(method, 32), method, 22)
    require(slot == get(0x64e1f58) and img.slots[slot] == get(0x1686e50), 'lossy slot')
    return [owner, display, debug, table, method, slot, img.slots[slot]]


def controls(rows):
    flips = 0
    indirect = {}
    for row in rows:
        target = row['target']
        raw, code = (bytes.fromhex(row[key]) for key in ('target_hex', 'source_hex'))
        fields = row['fields']
        for off in (0, len(code)-1):
            mutant = code[:off]+bytes([code[off] ^ 1])+code[off+1:]
            masked = next((f for f in fields if f['offset'] <= off < f['offset']+4), None)
            if masked:
                require(dirs['dest'](mutant, row['source'], masked['offset']) != masked['source'],
                        'mutated field end')
            else:
                require(bp.compare(mutant, raw, fields)['non_relocation_difference_offsets'] == [off],
                        'mutated instruction')
            flips += 1
        calls = []
        for off, i in decode(raw).items():
            if i.mnemonic in ('call', 'jmp') and 'rip' not in i.op_str and i.operands[0].type != dirs['cs'].x86.X86_OP_IMM:
                calls.append([off, i.mnemonic, i.op_str])
        if calls:
            indirect[target] = calls
    return dict(boundary_flips=flips, indirect=indirect)


def check(node, label):
    result = env['replay'](node, label)
    im = Image(WORK/('split-drop-report-env-'+label)/'driver')
    pairs = result['bindings']
    locations = []
    for address, (file, line, col) in SITES.items():
        path = (dirs['drop']['flush']['LIB']+'core/src/'+file).encode()
        for img, va in [(node, address), (im, pairs[address])]:
            require(img.read(img.slots[va], len(path)) == path, 'Location file')
        locations.append([address, pairs[address], node.slots[address], im.slots[pairs[address]],
                          path.decode(), line, col])
    rows = [row for row in result['rows'] if row['target'] in BODIES]
    require(len(rows) == len(BODIES), 'missing bodies')
    sources = {r['target']: r['source'] for r in rows}
    require(pairs[0x15ebba0] != sources[0x1687590], 'distinct display instances')
    routes = []
    for img, get in ((node, lambda x: x), (im, pairs.__getitem__)):
        display, debug = (t if img is node else sources[t] for t in (0x1687590, 0x1687260))
        routes.append(route(img, get, display, debug, 24))
        rejected(lambda: route(img, get, debug, display, 24), 'callback order')
        rejected(lambda: route(img, get, display, debug, 0), 'method')
    return dict(sha=SHA, locations=locations, rows=rows, routes=routes, twins=result['twins'],
                controls=controls(rows))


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
    print('Excluded 0x1687590 twin of 0x15ebba0 from distinct totals')
    unique = [r for r in rows if r['target'] != 0x1687590]
    print('Distinct', len(unique), sum(len(r['fields']) for r in unique), 'fields')
    for key in ('bytes', 'raw_equal_bytes', 'equal_non_relocation_bytes', 'raw_equal'):
        print(key, sum(r['comparison'][key] for r in unique))
    print('Rejected swapped callbacks, destructor dispatch, displacement flips and',
          result['controls']['boundary_flips'], 'boundary flips per link')
    record = HERE/'records.json'
    payload = (json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n').encode()
    if sys.argv[1:] == ['--write']:
        record.write_bytes(payload)
    require(payload == record.read_bytes(), 'records')
