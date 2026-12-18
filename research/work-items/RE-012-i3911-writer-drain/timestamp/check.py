"""Follow the drain to Chrono, including all four dynamic formatter slots."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
frame = runpy.run_path(str(HERE.parent/'frame/check.py'))
parent, joined = frame['parent'], frame['joined']
Image, bp, elf, dest, cfi, SHA = (parent[k] for k in ('Image', 'bp', 'elf', 'dest', 'cfi', 'SHA'))
require = bp.require
STAMP, DISPLAY, ERROR = 0x4779470, 0x4783120, 0x4779250
TABLE, FORMAT, PANIC, SITE = 0x6496c30, 0x43b857, 0x7e1775, 0x6496c60
GROW, ESC, RESUME, FREE, WRITE = 0x4787e90, 0x4778320, 0x63f0a50, 0x64df4a0, 0x64df6f0
METHODS = {0: 0x4779240, 24: 0x4778550, 32: 0x4779170, 40: 0x4779220}
GOT = {
    WRITE: (0x1680500, 'fmt5write'), 0x64e13c8: (0x5c54780, 'Error2io'),
    0x64df770: (0x1680bd0, 'expect_failed'), 0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
    0x64e1158: (0x1628bc0, 'NaiveDate$u20$as'), 0x64e1160: (0x162a760, 'NaiveTime$u20$as'),
    FREE: (0x635de30, '_rjem_sdallocx'), 0x64df498: (0x141e264, 'handle_error'),
}
BODIES = {
    STAMP: (336, 'NaiveDateTime$GT$9serialize', {
        103: DISPLAY, 115: TABLE, 122: FORMAT, 136: WRITE, 182: ERROR, 218: GROW,
        243: 0x64e13c8, 269: GROW, 282: PANIC, 289: SITE, 300: 0x64df770,
        318: ERROR, 326: RESUME, 332: 0x64df4c0}),
    DISPLAY: (81, 'Display', {21: 0x64e1158, 77: 0x64e1160}),
    ERROR: (206, 'drop_in_place$LT$std..io..error..Error',
            {104: FREE, 131: FREE, 178: FREE, 194: FREE, 202: RESUME}),
    GROW: (142, 'do_reserve_and_handle', {19: 0x64df498, 96: 0x4787da0, 138: 0x64df498}),
    METHODS[0]: (14, 'collect_str..Adapter', {9: ERROR}),
    METHODS[24]: (16, 'write_str', {8: ESC}),
    METHODS[32]: (162, 'write_char', {154: ESC}),
    METHODS[40]: (19, 'write_fmt', {9: TABLE, 15: WRITE}),
}
PC32 = {DISPLAY, TABLE, FORMAT, PANIC, SITE}
WORK = Path('work/stamp-3911')


def unwind(node, link, t, a, personalities):
    x, y = cfi(node, t), cfi(link, a)
    if t == STAMP and x != y:
        require(y == dict(x, program=x['program']+'00000000'), 'four DW_CFA_nop bytes')
    else:
        require(x == y, 'CFI')
    out = dict(target=x, source=y)
    for im, addr, personality in zip((node, link), (t, a), personalities):
        fde = im.fdes[addr]
        if t in (STAMP, ERROR):
            p = fde['cie'] + 19
            require(im.slots[p+struct.unpack('<i', im.read(p, 4))[0]] == personality, 'personality')
            size = 41 if t == STAMP else 14
            data = im.read(fde['lsda'], size)
            require(out.setdefault('lsda', data.hex()) == data.hex(), 'LSDA')
            if t == STAMP:
                require(len(x['sites']) == 6 and data[:5].hex() == 'ff9b250120' and data[37:].hex() == '7f000000', 'filter')
            else:
                require(data[:4].hex() == 'ffff010a', 'drop cleanup')
        else:
            require(fde['lsda'] is None, 'unexpected LSDA')
    return out


def replay(node, label):
    link = Image(WORK/label/'driver')
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](link.data, link.secs) if k == 2 and n}
    rel = list(struct.iter_unpack('<QQq', link.section('.rela.text')))
    split = label.startswith('split-')
    # The alternative build puts write in output. Preserve the exact native edge.
    edges = parent['EDGES']
    original = edges[596]
    if split:
        edges[596] = (*original[:2], '11report_rows6output5write')
    try:
        drain, code = parent['compare'](node, link)
    finally:
        edges[596] = original
    root, = drain['records']
    root['source_hex'] = code.hex()
    write, = [e['source'] for e in root['bindings'] if e['target'] == frame['FRAME']]
    if label in ('retain', 'eight'):
        buf = link.read(write, funcs[write][1])
        a = dest(buf, write, 102)
        require(len(buf) == 815 and buf[101] == 232 and '11collect_str' in funcs[a][0]
                and funcs[a][1] == (316 if label == 'retain' else 306)
                and (write+102, 4, -4) in [(o, i & 0xffffffff, v) for o, i, v in rel
                                           if o == write+102], 'control split')
        return dict(frame_size=len(buf), frame_hex=buf.hex(), callee=funcs[a][0],
                    size=funcs[a][1], callee_hex=link.read(a, funcs[a][1]).hex())

    rotation = joined['rotation'](node, link, drain)
    result = frame['replay'](node, label, link)
    require(result['rows'][0]['source'] == write, 'drain to frame')
    mapping = {STAMP: result['stamp']['source']}
    for h in result['sequence']['helpers']:
        if h['target'] in (ESC, GROW):
            mapping[h['target']] = h['source']
    require(len(mapping) == 3, 'sequence links')
    frame_links = {e['target']: e['source'] for e in result['rows'][0]['bindings']}
    require(frame_links[GROW] == mapping[GROW] == frame_links[0x14cac50], 'reserve sharing')
    mapping.update({t: frame_links[t] for t in (FREE, RESUME, 0x64df498)})
    personalities = [root['unwind'][k]['personality'] for k in ('target', 'source')]
    rows = []
    for t, (n, role, edges) in BODIES.items():
        a = mapping[t]
        name, length = funcs[a]
        require(role in name and length == n and link.fdes[a]['end'] == a+n
                and node.fdes[t]['end'] == t+n, 'symbol or FDE '+hex(t))
        raw, src = node.read(t, n), link.read(a, n)
        fields = [dict(offset=o-a, kind=i & 0xffffffff, addend=d)
                  for o, i, d in rel if a <= o < a+n]
        require([f['offset'] for f in fields] == list(edges), 'fields')
        bounds = []
        for f in fields:
            o = f['offset']
            x, y = edges[o], dest(src, a, o)
            kind = 9 if x in GOT else 2 if x in PC32 else 4
            require(dest(raw, t, o) == x and mapping.setdefault(x, y) == y and f['kind'] == kind
                    and f['addend'] == -4, 'operand '+hex(t))
            item = dict(offset=o, target=x, source=y)
            if x in GOT:
                addr, hint = GOT[x]
                symbol, size = funcs[link.slots[y]]
                require(node.slots[x] == addr and hint in symbol, 'slot')
                item.update(target_function=addr, source_function=link.slots[y], symbol=symbol,
                            target_size=node.fdes[addr]['end']-addr, source_size=size)
            elif x == RESUME:
                item.update(native_import=node.unwind(x), source_import=link.unwind(y))
            elif x == TABLE:
                for im, b in [(node, x), (link, y)]:
                    require(im.read(b, 48) == struct.pack('<6Q', 0, 24, 8, 0, 0, 0)
                            and all(b+i not in im.slots for i in (8, 16)), 'formatter layout')
                for i, method in METHODS.items():
                    require(node.slots[x+i] == method and
                            mapping.setdefault(method, link.slots[y+i]) == link.slots[y+i], 'method')
                item.update(methods=[(i, m, mapping[m]) for i, m in METHODS.items()])
            elif x in (FORMAT, PANIC):
                value = b'\xc0\0' if x == FORMAT else b'there should be an error'
                require(node.read(x, len(value)) == link.read(y, len(value)) == value, 'literal')
                item.update(data=value.hex())
            elif x == SITE:
                for im, b in [(node, x), (link, y)]:
                    ptr, size, line, column = struct.unpack('<QQII', im.read(b, 24))
                    require((ptr, line, column) == (0, 451, 52) and
                            im.read(im.slots[b], size).endswith(b'/src/ser.rs'), 'panic site')
                item.update(line=451, column=52)
            elif x == 0x4787da0:
                require('finish_grow' in funcs[y][0], 'growth')
                item.update(symbol=funcs[y][0], source_size=funcs[y][1],
                            target_size=node.fdes[x]['end']-x)
            bounds.append(item)

        def accepts(buf):
            return (len(buf) == n and all(dest(buf, t, o) == x for o, x in edges.items())
                    and bp.compare(src, buf, fields)['relocation_qualified'])

        require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'extent')
        for i, byte in enumerate(raw):
            require(not accepts(raw[:i]+bytes([byte ^ 1])+raw[i+1:]), 'mutation')
        rows.append(dict(target=t, source=a, symbol=name, target_hex=raw.hex(), source_hex=src.hex(),
                         comparison=bp.compare(src, raw, fields), fields=fields, bindings=bounds,
                         unwind=unwind(node, link, t, a, personalities), rejected_flips=n))
    require(len(set(mapping.values())) == len(mapping), 'formatter aliases')
    require(mapping[ERROR] not in [r['source'] for r in result['rows'][2:]], 'distinct formatter error')
    if split:
        flush = runpy.run_path(str(HERE.parent/'flush/check.py'))
        extra = flush['replay'](node, link, (drain, code))
        buffered, inner, outer = extra['comparisons']
        output, = [e for e in result['rows'][1]['bindings'] if e['target'] == flush['FLUSH']]
        require(buffered['source'] == output['source'] and
                inner['source'] == outer['source'] == result['rows'][3]['source'], 'flush placement')
        result.update(flush=buffered, inner_drop=inner, downstream=extra['downstream'])
    result.update(drain=drain, rotation=rotation, formatter=rows)
    return result


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    print('RE-012 #3911 transport Linux x86-64 node #115', SHA)
    result = replay(node, 'a')
    require(result == replay(node, 'b'), 'two links')
    table, rotation = [h for h in result['drain']['helpers'] if h['target'] in (0x476be20, 0x1546570)]
    for r in [*result['drain']['records'], table, rotation, *result['rows'],
              result['sequence'], *result['formatter']]:
        t = r.get('target', r.get('start'))
        c = r.get('comparison', {})
        if c.get('relocation_qualified'):
            print(hex(t), c['bytes'], 'bytes', c['raw_equal_bytes'], 'raw',
                  c['equal_non_relocation_bytes'], 'equal outside fields')
    print('Split builds, including the flush reached by both drain and record')
    split = result['split'] = replay(node, 'split-a')
    require(split == replay(node, 'split-b'), 'two split links')
    for variant, expected in [(result, 354), (split, 36)]:
        writer, = [h for h in variant['drain']['helpers'] if h['target'] == 0x14c3950]
        require(writer['source_length'] == expected and writer['target_length'] == 354,
                'writer extent')
        calls = {e['target']: e['source'] for e in variant['drain']['records'][0]['bindings']}
        print('writer', expected, 'vs 354, drain error', hex(calls[frame['STREAM_ERROR']]),
              'frame, record and timestamp errors',
              *(hex(r['source']) for r in [*variant['rows'][2:], variant['formatter'][2]]))
    for r in [*split['rows'], split['sequence'], *split['formatter']]:
        c = r['comparison']
        print('split', hex(r.get('target', r.get('start'))), c['bytes'], 'bytes',
              c['raw_equal_bytes'], 'raw', c['equal_non_relocation_bytes'], 'equal outside fields')
    for helper in result['sequence']['helpers'][-2:]:
        print(hex(helper['target']), helper['source_size'], 'vs', helper['target_size'], 'unmatched')
    for label in ('retain', 'eight'):
        control = result[label] = replay(node, label)
        print(label, control['frame_size'], 'frame calls', control['size'], 'collect_str')
    print('Both pairs of links agree. All formatter position flips and both length changes rejected.')
    path = HERE/'records.json'
    data = (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'saved evidence differs')
