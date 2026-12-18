"""Check the lazy writer and Unix path conversion reached from the #115 drain."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
stamp = runpy.run_path(str(HERE.parent/'timestamp/check.py'))
Image, bp, elf, dest, cfi, SHA, WORK = (stamp[k] for k in
                                      ('Image', 'bp', 'elf', 'dest', 'cfi', 'SHA', 'WORK'))
require = bp.require
WRITER, PANIC, DROP, OPEN = 0x14c3950, 0x14c3ac0, 0x14c48d0, 0x15b6b70
FLUSH, INNER, OUTER, RESUME = 0x1533e80, 0x1538380, 0x14c4d00, 0x63f0a50
MALLOC, FREE, REALLOC, OOM = 0x64df480, 0x64df4a0, 0x64df588, 0x64df498
COPY, CLOSE, BAD, SITE = 0x64df508, 0x64dfe78, 0x64c2fb8, 0x63f8e10
IMPORTS = {COPY: 'memcpy', CLOSE: 'close', 0x64ec8c8: 'open64', 0x64dffc8: '__errno_location'}
GOT = {
    MALLOC: (0x6355830, '_rjem_malloc'), FREE: (0x635de30, '_rjem_sdallocx'),
    REALLOC: (0x635a7a0, '_rjem_realloc'), OOM: (0x141e264, '12handle_error'),
    0x64df4b0: (0x5ca84b0, '7Display3fmt'), 0x64df6b8: (0x1680e80, '9panic_fmt'),
    0x64df4c0: (0x1680cab, '16panic_in_cleanup'), 0x64df720: (0x167fa70, '9Formatter3pad'),
    0x64e0a30: (0x167e030, '19from_bytes_with_nul'), 0x64df718: (0x141e960, 'spec_new_impl'),
    0x64df690: (0x141e170, '__from_vec_unchecked'), 0x64e0750: (0x5c700a0, '5Error3new'),
}
STRINGS = {0x4304a5: b'\xc0\x02: \xc0\0',
           0x949b01: b'must specify at least one of read, write, or append access',
           0x949b3b: b'creating or truncating a file requires write or append access'}
PC32 = {*STRINGS, 0x1500960, SITE, BAD, 0x5c810e0}
# Complete symbol length, name fragment, LSDA bytes through last entry, field targets.
BODIES = {
    WRITER: (354, '11report_rows6writer', 31, {
        96: MALLOC, 123: COPY, 166: OPEN, 188: MALLOC, 204: DROP, 264: PANIC,
        280: OOM, 296: OOM, 331: RESUME, 342: CLOSE, 350: RESUME}),
    PANIC: (103, 'inner5Liner6writer', 21, {
        18: 0x1500960, 40: 0x64df4b0, 52: 0x4304a5, 59: SITE, 70: 0x64df6b8,
        85: OUTER, 93: RESUME, 99: 0x64df4c0}),
    0x1500960: (23, 'Display$GT$3fmt', 0, {19: 0x64df720}),
    DROP: (133, 'drop_in_place$LT$core..option..Option', 12, {
        36: FLUSH, 53: INNER, 73: FREE, 89: CLOSE, 112: FREE, 121: CLOSE, 129: RESUME}),
    OPEN: (292, 'OpenOptions4open', 19, {
        68: COPY, 94: 0x64e0a30, 108: BAD, 141: 0x5c97060, 207: FREE, 235: 0x5c810e0,
        256: 0x5c78c10, 280: FREE, 288: RESUME}),
    0x167e030: (273, 'from_bytes_with_nul', 0, {}),
    0x5c810e0: (33, 'File4open0', 0, {19: 0x5c97060}),
    0x5c97060: (454, 'File6open_c', 0, {
        226: 0x64ec8c8, 241: 0x64dffc8, 251: 0x64ec8c8, 293: 0x5c74b90,
        386: 0x949b01, 400: 0x949b3b, 416: 0x64e0750}),
    0x5c74b90: (206, 'drop_in_place', 14, {
        107: FREE, 131: FREE, 178: FREE, 194: FREE, 202: RESUME}),
    0x5c78c10: (184, 'run_with_cstr_allocating', 17, {
        32: 0x64df718, 91: BAD, 131: FREE, 172: FREE, 180: RESUME}),
    0x141e960: (378, 'spec_new_impl', 0, {
        43: MALLOC, 79: COPY, 290: 0x64df690, 360: OOM, 374: OOM}),
    0x141e170: (225, '__from_vec_unchecked', 21, {
        59: REALLOC, 94: FREE, 129: 0x141e0e0, 162: OOM, 178: OOM, 213: FREE, 221: RESUME}),
    0x141e0e0: (130, 'finish_grow', 0, {40: REALLOC, 71: MALLOC}),
}


# Additional driver roots expose the transport copy of the optional file destructor.
flush = runpy.run_path(str(HERE.parent/'flush/check.py'))
OPTION, FINISH, ERROR = 0x4770030, 0x4779700, 0x4779250
CONSTANTS = dict(flush['DATA'])
CONSTANTS[0x6496c78] = CONSTANTS.pop(0x63fd680)
PC32.update(CONSTANTS)
IMPORTS.update(flush['IMPORTS'])
GOT.update(flush['CALLS'])
BUFFER = {
    OPTION: (103, 'drop_in_place$LT$core..option..Option', 12, {
        23: FINISH, 43: FREE, 59: CLOSE, 82: FREE, 91: CLOSE, 99: RESUME}),
    FINISH: (442, 'BufWriter$LT$W$GT$$u20$as', 49, {
        47: 0x64dffc0, 54: 0x64dffc8, 156: ERROR, 204: 0x64df568,
        249: 0x6496c78, 303: 0x64df568, 319: 0x6496c78, 335: ERROR,
        347: 0x64c34d0, 359: 0x64df570, 368: 0x64c3960, 382: 0x64df570,
        389: 0x64c3960, 400: 0x64df570, 424: 0x64df578, 432: RESUME, 438: 0x64df4c0}),
    ERROR: (206, 'drop_in_place$LT$std..io..error..Error', 14, {
        104: FREE, 131: FREE, 178: FREE, 194: FREE, 202: RESUME}),
}


def static_data(im, address, key, source):
    if key in CONSTANTS:
        return dict(value=CONSTANTS[key], ptr=flush['constant'](im, address, CONSTANTS[key]))
    if key in STRINGS:
        value = STRINGS[key]
        require(im.read(address, len(value)) == value, 'literal')
        return value.hex()
    if key == BAD:
        value = b'file name contained an unexpected NUL byte'
        pos = (20, 0)
    elif source:
        value = b'joined-3911/location.rs'
        lines = source.read_bytes().splitlines()
        line, = [i for i, text in enumerate(lines) if b'panic!(' in text]
        pos = (line+1, lines[line].index(b'panic!(')+1)
    else:
        value, pos = b'base/src/liner.rs', (75, 29)
    ptr = im.slots[address]
    require(im.read(address, 24) == struct.pack('<QQII', 0, len(value), *pos)
            and im.read(ptr, len(value)) == value, 'panic or NUL error record')
    return dict(ptr=ptr, value=value.decode(), words=pos)


def replay(node, label):
    family = stamp['replay'](node, label)
    link = Image(WORK/label/'driver')
    root, = family['drain']['records']
    helpers = {h['target']: h for h in family['drain']['helpers']}
    writer = helpers[WRITER]
    record = family['rows'][1]
    refs = [b for b in record['bindings'] if b['target'] == WRITER]
    require([(b['offset'], b['source']) for b in refs] ==
            [(24, writer['source']), (93, writer['source'])], 'record and drain accessors')
    if label == 'split-assign':
        raw, src = node.read(WRITER, 354), bytes.fromhex(writer['source_hex'])
        diff = [i for i, (x, y) in enumerate(zip(raw, src)) if x != y and not any(
            f['offset'] <= i < f['offset']+4 for f in writer['relocations'])]
        require(len(src) == len(raw) and diff == list(range(14, 22))
                and not writer['comparison']['relocation_qualified'], 'assignment control')
        return dict(writer=writer, outside_field_differences=diff)

    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](link.data, link.secs) if k == 2 and n}
    rel = list(struct.iter_unpack('<QQq', link.section('.rela.text')))
    mapping = {k: helpers[k]['source'] for k in (WRITER, FLUSH, OUTER)}
    mapping[INNER] = family['inner_drop']['source']
    require(mapping[INNER] == mapping[OUTER] == family['rows'][3]['source'], 'drop sharing')
    for b in record['bindings'] + family['flush']['bindings']:
        if b['target'] in (FLUSH, INNER, OUTER, RESUME, COPY, 0x64dffc8):
            require(mapping.setdefault(b['target'], b['source']) == b['source'], 'stream link')
    rows = []
    bodies = BODIES.copy()
    if label.startswith('split-file'):
        bodies.update(BUFFER)
        mapping[OPTION], = [a for a, (s, n) in funcs.items() if n == 103 and
                            'drop_in_place$LT$core..option..Option' in s and 'BufWriter' in s]
        # The two calls are from the normal and cleanup paths of the outer destructor.
        for pos, target in [(61, FINISH), (175, OPTION)]:
            buf = node.read(0x4770570, 213)
            require(buf[pos-1] == 232 and dest(buf, 0x4770570, pos) == target, 'parent call')
    for t, (n, hint, count, edges) in bodies.items():
        a = mapping[t]
        symbol, size = funcs[a]
        require(size == n and hint in symbol and node.fdes[t]['end'] == t+n
                and link.fdes[a]['end'] == a+n, 'extent '+hex(t))
        src, raw = link.read(a, n), node.read(t, n)
        if t == OPEN:
            for text in (src, raw):
                require(text[36:39].hex() == '4981fd' and text[43:45].hex() == '0f87',
                        'unsigned length guard')
                cutoff, = struct.unpack_from('<I', text, 39)
                require([length > cutoff for length in (382, 383, 384)] == [False, False, True]
                        and dest(text, 0, 45) == 232, 'path allocation threshold')
        if t == WRITER:
            require(raw[181:186].hex() == 'bf00400000', '16 KiB allocation')
        fields = [dict(offset=o-a, kind=i & 0xffffffff, addend=d)
                  for o, i, d in rel if a <= o < a+n]
        require([f['offset'] for f in fields] == list(edges), 'field inventory')
        bindings = []
        for f in fields:
            o = f['offset']
            x, y = edges[o], dest(src, a, o)
            kind = 9 if x in GOT or x in IMPORTS else 2 if x in PC32 else 4
            require(f['kind'] == kind and dest(raw, t, o) == x and
                    mapping.setdefault(x, y) == y, 'edge '+hex(t)+'+'+str(o))
            if f['addend'] != -4:
                sec = '.data.rel.ro' if x == SITE else '.rodata' if x in STRINGS else '.text'
                require(kind != 9 and link.secs[sec]['addr']+f['addend']+4 == y, 'section addend')
            edge = dict(offset=o, target=x, source=y)
            if x in GOT:
                v, name = GOT[x]
                u = link.slots[y]
                require(node.slots[x] == v and mapping.setdefault(v, u) == u
                        and name in funcs[u][0], 'GOT destination')
                edge.update(target_function=v, source_function=u, symbol=funcs[u][0],
                            target_length=node.fdes[v]['end']-v, source_length=funcs[u][1])
            elif x in IMPORTS:
                require(node.slots[x] == link.slots[y] == IMPORTS[x], 'dynamic import')
                edge.update(name=IMPORTS[x])
            elif x == RESUME:
                edge.update(native_import=node.unwind(x), source_import=link.unwind(y))
            elif x in STRINGS or x in CONSTANTS or x in (SITE, BAD):
                edge.update(native_data=static_data(node, x, x, None),
                            source_data=static_data(link, y, x, WORK/label/'location.rs'))
            else:
                require(x in bodies or x in (INNER, OUTER, FLUSH), 'unbound edge')
            bindings.append(edge)

        def accepts(data):
            return (len(data) == n and all(dest(data, t, o) == x for o, x in edges.items())
                    and bp.compare(src, data, fields)['relocation_qualified'])

        require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'comparison')
        for i, byte in enumerate(raw):
            require(not accepts(raw[:i]+bytes([byte ^ 1])+raw[i+1:]), 'mutation')
        unwind = cfi(node, t)
        linked = cfi(link, a)
        if t == FINISH:
            require(unwind == dict(linked, program=linked['program']+'00000000'), 'CFI padding')
            unwind = dict(native=unwind, linked=linked)
        else:
            require(unwind == linked, 'CFI '+hex(t))
        lsda = None
        for im, va, side in ((node, t, 'target'), (link, a, 'source')):
            fde = im.fdes[va]
            require((fde['lsda'] is not None) == bool(count), 'LSDA presence')
            if count:
                p = fde['cie']+19
                require(im.slots[p+struct.unpack('<i', im.read(p, 4))[0]] ==
                        root['unwind'][side]['personality'], 'personality')
                data = im.read(fde['lsda'], count)
                if t in (PANIC, FINISH):
                    header = 'ff9b11010c' if t == PANIC else 'ff9b2d0127'
                    require(data[:5].hex() == header and count == 4+data[2]
                            and data[5+data[4]:] == bytes([127])+bytes(count-6-data[4]), 'filter')
                else:
                    require(data[:4] == bytes([255, 255, 1, count-4]), 'LSDA header')
                require(lsda is None or lsda == data.hex(), 'LSDA equality')
                lsda = data.hex()
        rows.append(dict(target=t, source=a, symbol=symbol, fields=fields, bindings=bindings,
                         target_hex=raw.hex(), source_hex=src.hex(), unwind=unwind, lsda=lsda,
                         comparison=bp.compare(src, raw, fields), rejected_mutations=n))
    require(len(set(mapping.values())) == len(mapping)-1, 'additional folded addresses')
    if OPTION in mapping:
        formatter = family['formatter'][2]
        require(formatter['target'] == ERROR and formatter['source'] != mapping[ERROR],
                'formatter and destructor error copies')
        return dict(rows=rows[-3:], formatter_error=formatter['source'],
                    writer_drop=helpers[0x4770570], writer=writer, optional_drop=mapping[DROP])
    return dict(rows=rows, record_calls=refs, drain=root, shared_drop=mapping[INNER],
                flush=mapping[FLUSH], writer_drop=helpers[0x4770570])


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    print('RE-012 #3911 transport Linux x86-64 node #115', SHA)
    require(bp.digest(node.data) == SHA, 'target digest')
    result = replay(node, 'split-lazy-a')
    require(result == replay(node, 'split-lazy-b'), 'independent links')
    result['control'] = replay(node, 'split-assign')
    extra = result['buffers'] = replay(node, 'split-file-a')
    require(extra == replay(node, 'split-file-b'), 'buffer links')
    for row in result['rows'] + extra['rows']:
        c = row['comparison']
        print(hex(row['target']), c['bytes'], 'bytes', c['raw_equal_bytes'], 'raw',
              c['equal_non_relocation_bytes'], 'outside fields', len(row['fields']), 'bindings')
    print('Links agree. All position flips and both length changes rejected.')
    print('Assignment control differs outside fields at', result['control']['outside_field_differences'])
    path = HERE/'records.json'
    data = (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'saved comparison')
