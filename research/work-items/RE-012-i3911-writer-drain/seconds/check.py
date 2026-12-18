"""Follow the two f64 fields into the same report driver's decimal formatter."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
integer = runpy.run_path(str(HERE.parent/'integer/check.py'))
Image, SHA, WORK, bp, elf, cfi, dest, stamp, FLOAT, ENTRY, GROW, COPY = (
    integer[k] for k in ('Image', 'SHA', 'WORK', 'bp', 'elf', 'cfi', 'dest', 'stamp',
                         'FLOAT', 'ENTRY', 'GROW', 'COPY'))
require = bp.require
TAIL, SLOT, WRITE, DECIMAL, DATA = 0x4774eb0, 0x64e13d0, 0x5d0e4c0, 0x5d0eae0, 0x950b00
SPEC = (384, 'serialize_entry', {103: integer['ESCAPE'], 187: TAIL, 194: integer['MESSAGE'],
        201: integer['SER'], 212: integer['PANIC'], 245: GROW, 284: GROW, 317: GROW, 362: GROW})
REFERENCE = HERE.parents[1]/'RE-002-node115-zmij-source-link/linked-comparison.json'


def site(im, addr, linked):
    zero, n, line, col = struct.unpack('<QQII', im.read(addr, 24))
    path = im.read(im.slots[addr], n)
    if path.endswith(b'/ops/bit.rs'):
        require(path == stamp['frame']['seq']['PATH'].split(b'/alloc/')[0]+b'/core/src/ops/bit.rs',
                'core location')
        suffix = 'bit.rs'
    else:
        require(path.endswith(b'/zmij'+(b'-1.0.23' if linked else b'')+b'/src/lib.rs'), 'zmij path')
        suffix = 'zmij/src/lib.rs'
    require(zero == 0, 'unrelocated site')
    return [suffix, line, col]


def decimal_rows(node, im, funcs, reloc, mapped, single):
    data = REFERENCE.read_bytes()
    require(bp.digest(data) == '0e59c1b149e8d8929ec70874ec09db0b29df3ead10898edc39b63396fd642669',
            'independent placement')
    ref = json.loads(data)
    require(ref['target_sha256'] == SHA, 'placement target')
    helpers = {h['got']: h for h in ref['helpers']['helpers']}
    rows = []
    formatter = 'zmij..private..Sealed$GT$20write_to_zmij_buffer' if single else '4zmij5write'
    for t, hint in [(WRITE, formatter), (DECIMAL, '4zmij10to_decimal')]:
        record, = [r for r in ref['records'] if r['start'] == t]
        a = mapped[t]
        name, n = funcs[a]
        raw, code = node.read(t, n), im.read(a, n)
        require(record['end'] == node.fdes[t]['end'] == t+n and im.fdes[a]['end'] == a+n
                and hint in name and bp.digest(raw) == record['sha256'], 'full formatter')
        fields = reloc(a, n)
        ref_fields = record['builds'][0]['fields']
        require(len(fields) == len(ref_fields), 'field count')
        edges = {}
        bindings = []
        for f, (o, kind, symbol, x, bias) in zip(fields, ref_fields):
            y = dest(code, a, o)
            require(bias == -4 and dest(raw, t, o) == x and mapped.setdefault(x, y) == y,
                    'formatter binding')
            edges[o] = x
            edge = dict(target=x, source=y, offset=o)
            section = None
            if x == DATA:
                section = '.rodata'
                buf = node.read(x, 17152)
                require(buf == im.read(y, len(buf)), 'cached powers')
                edge.update(table_sha256=bp.digest(buf))
            elif x == DECIMAL:
                section = '.text'
            elif kind == 2:
                section = '.data.rel.ro'
                loc = site(node, x, False)
                require(loc == site(im, y, True), 'overflow location')
                edge.update(site=loc)
            elif symbol in ('memmove', 'memset'):
                require(node.slots[x] == im.slots[y] == symbol, 'libc')
                edge.update(import_name=symbol)
            else:
                h = helpers[x]
                require(node.slots[x] == h['target'] and funcs[im.slots[y]][0] == h['symbol']
                        == symbol, 'panic slot')
                edge.update(native=node.slots[x], linked=im.slots[y], symbol=symbol)
            expected = -4 if not section else y-im.secs[section]['addr']-4
            require(f == dict(offset=o, kind=kind, addend=expected), 'relocation '+str(f))
            bindings.append(edge)

        def accepts(buf):
            return (len(buf) == n and all(dest(buf, t, o) == x for o, x in edges.items())
                    and bp.compare(code, buf, fields)['relocation_qualified'])

        require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'bounds')
        for i, byte in enumerate(raw):
            require(not accepts(raw[:i]+bytes([byte ^ 1])+raw[i+1:]), 'mutation')
        require(node.fdes[t]['lsda'] is None and im.fdes[a]['lsda'] is None, 'LSDA')
        native, linked = cfi(node, t), cfi(im, a)
        shorter, longer = (native, linked) if t == WRITE else (linked, native)
        if single:
            require(native == linked, 'single-unit formatter CFI')
        else:
            require(dict(shorter, program=shorter['program']+'00'*4) == longer, 'CFI padding')
        rows.append(dict(target=t, source=a, symbol=name, target_hex=raw.hex(), source_hex=code.hex(),
                         comparison=bp.compare(code, raw, fields), bindings=bindings, fields=fields,
                         target_cfi=native, source_cfi=linked))
    require(len(set(mapped.values())) == len(mapped), 'collapsed binding')
    return rows


def replay(node, label):
    im = Image(WORK/label/'driver')
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](im.data, im.secs) if k == 2 and n}
    rel = list(struct.iter_unpack('<QQq', im.section('.rela.text')))

    def reloc(a, n):
        return [dict(offset=o-a, kind=i & 0xffffffff, addend=d) for o, i, d in rel if a <= o < a+n]

    parent = stamp['parent']
    edges = parent['EDGES']
    original = edges[596]
    try:
        edges[596] = (*original[:2], '11report_rows6output5write')
        drain, code = parent['compare'](node, im)
    finally:
        edges[596] = original
    root, = drain['records']
    frame = dest(code, root['source_va'], 596)
    if label == 'split-no-counts':
        name, n = funcs[frame]
        require('11report_rows6output5write' in name and n == 3629
                and im.fdes[frame]['end'] == frame+n and node.fdes[0x47744e0]['end'] == 0x47744e0+791,
                'seven-unit control')
        return dict(target=0x47744e0, source=frame, source_hex=im.read(frame, n).hex(),
                    target_size=791, source_size=n, target_hex=node.read(0x47744e0, 791).hex())
    unified = label in ('split-unified-a', 'split-unified-b', 'split-drop-report-a', 'split-drop-report-b',
                        'split-drop-report-dir-a', 'split-drop-report-dir-b',
                        'split-drop-report-env-a', 'split-drop-report-env-b')
    counts = unified or label.startswith('split-counts-') or label == 'split-unified-no-error'
    if unified:
        family = stamp['replay'](node, label)
        seq = family['sequence']
        require(family['rows'][0]['source'] == frame, 'same drain and frame')
    elif counts:
        family = stamp['frame']['replay'](node, label, im, stamp_size=326)
        seq = family['sequence']
        gap = family['stamp']
        t = stamp['STAMP']
        require(family['rows'][0]['source'] == frame and node.fdes[t]['end'] == t+336
                and dest(im.read(frame, 791), frame, 82) == gap['source'], 'timestamp edge')
        raw, code = node.read(t, 336), im.read(gap['source'], 326)
        optional = dest(code, gap['source'], 177)
        symbol, length = funcs[optional]
        require('Option$LT$std..io..error..Error' in symbol and length == 211
                and im.fdes[optional]['end'] == optional+length
                and im.read(optional+8, 5).hex() == '4885ff7412', 'optional error guard')
        for native_field, linked_field in ((182, 177), (318, 308)):
            require(raw[native_field-6:native_field].hex() == '4885ff7405e8'
                    and dest(raw, t, native_field) == stamp['ERROR']
                    and code[linked_field-1] == 232
                    and dest(code, gap['source'], linked_field) == optional
                    and dict(offset=linked_field, kind=4, addend=-4) in gap['fields'],
                    'different cleanup boundary')
        gap.update(optional_drop=dict(source=optional, symbol=symbol, size=length,
                                      source_hex=im.read(optional, length).hex()))
        gap.update(target=t, target_hex=node.read(t, 336).hex(), target_size=336,
                   target_cfi=cfi(node, t), source_cfi=cfi(im, gap['source']))
    else:
        seq = stamp['frame']['seq']['compare'](node, im, drain_frame=frame, drain_offset=364, split=True)
        require(seq['caller']['source_size'] == 815 and seq['caller']['target_size'] == 791,
                'unmatched frame')
    h = {item['target']: item for item in seq['helpers']}
    if label == 'split-unwrapped':
        require(h[FLOAT]['source_size'] == 610 and h[ENTRY]['source_size'] == 806,
                'unwrapped control')
        return dict(integer=h[ENTRY], floating=h[FLOAT])
    rows, mapped = integer['entries'](node, im, h, {**integer['SPECS'], FLOAT: SPEC})
    a = mapped[TAIL]
    symbol, n = funcs[a]
    single = counts or label == 'split-direct' or label.startswith('split-newtype-')
    require('Seconds' in symbol and '9serialize' in symbol and n == (230 if single else 226)
            and im.fdes[a]['end'] == a+n and node.fdes[TAIL]['end'] == TAIL+230, 'tail extents')
    raw, buf = node.read(TAIL, 230), im.read(a, n)
    require(node.fdes[TAIL]['lsda'] is None and im.fdes[a]['lsda'] is None, 'value LSDA')
    fields = reloc(a, n)
    require(raw[94:96] == b'\xff\x15' and dest(raw, TAIL, 96) == SLOT and node.slots[SLOT] == WRITE,
            'native formatter slot')
    if single:
        edges = {96: SLOT, 141: COPY, 186: GROW, 220: GROW}
        require(fields == [dict(offset=o, kind=9 if o < 150 else 4, addend=-4)
                           for o in edges], 'indirect tail operands')
        mapped[SLOT] = dest(buf, a, 96)
        mapped[WRITE] = im.slots[mapped[SLOT]]
        require(im.slots[mapped[COPY]] == node.slots[COPY] == 'memcpy', 'copy import')
        bindings = []
        for o, x in edges.items():
            y = dest(buf, a, o)
            require(dest(raw, TAIL, o) == x and mapped[x] == y, 'tail destination')
            bindings.append(dict(offset=o, target=x, source=y))
        cmp = bp.compare(buf, raw, fields)
        require(cfi(node, TAIL) == cfi(im, a), 'value CFI')

        def accepts(data):
            return (len(data) == n and all(dest(data, TAIL, o) == x for o, x in edges.items())
                    and bp.compare(buf, data, fields)['relocation_qualified'])

        if label == 'split-direct':
            require(not accepts(raw) and buf[11:23] == raw[14:23]+raw[11:14]
                    and all(11 <= i < 23 for i in cmp['non_relocation_difference_offsets']),
                    'writer load order')
        else:
            require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'bounds')
            for i, byte in enumerate(raw):
                require(not accepts(raw[:i]+bytes([byte ^ 1])+raw[i+1:]), 'value mutation')
    else:
        require(fields == [dict(offset=o, kind=k, addend=-4)
                           for o, k in [(95, 4), (140, 9), (185, 4), (216, 4)]], 'direct operands')
        require(buf[94] == 232, 'direct formatter')
        mapped[WRITE] = dest(buf, a, 95)
        for x, y, t in [(141, 140, COPY), (186, 185, GROW), (220, 216, GROW)]:
            require(dest(raw, TAIL, x) == t and dest(buf, a, y) == mapped[t], 'copy or reserve')
    tail = dict(target=TAIL, source=a, symbol=symbol, target_hex=raw.hex(), source_hex=buf.hex(),
                fields=fields, slot=SLOT, native=WRITE, linked=mapped[WRITE],
                target_cfi=cfi(node, TAIL), source_cfi=cfi(im, a))
    require(node.fdes[stamp['frame']['FRAME']]['end'] == stamp['frame']['FRAME']+791
            and im.fdes[frame]['end'] == frame+(791 if counts else 815), 'frame extents')
    if single:
        tail.update(comparison=cmp, bindings=bindings, source_slot=mapped[SLOT])
        rows.append(tail)
    rows += decimal_rows(node, im, funcs, reloc, mapped, single)
    if label == 'split-direct':
        return tail
    if unified:
        return dict(target_sha256=SHA, rows=rows, family=family)
    if counts:
        return dict(target_sha256=SHA, rows=rows, drain=root, frame_rows=family['rows'],
                    sequence=seq, timestamp_gap=gap)
    return dict(target_sha256=SHA, rows=rows, **({} if single else {'tail_gap': tail}),
                drain=root['source_va'],
                frame_gap=seq['caller'], sequence=seq['source_va'], stats=h[integer['STATS']],
                keys=seq['keys'])


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    require(bp.digest(node.data) == SHA, 'node digest')
    print('RE-012 #3911 transport Linux x86-64 node #115', SHA)
    result = replay(node, 'split-newtype-a')
    require(result == replay(node, 'split-newtype-b'), 'two newtype builds')
    result['direct_control'] = replay(node, 'split-direct')
    result['prior'] = prior = replay(node, 'split-seconds-a')
    require(prior == replay(node, 'split-seconds-b'), 'two builds')
    result['control'] = replay(node, 'split-unwrapped')
    for row in result['rows']:
        c = row['comparison']
        exact_cfi = (row['target_cfi'] == row['source_cfi'] if 'target_cfi' in row
                     else 'cfi' in row)
        print(hex(row['target']), c['bytes'], 'bytes', c['raw_equal_bytes'], 'raw',
              c['equal_non_relocation_bytes'], 'outside fields', len(row['fields']), 'bindings',
              'CFI equal', exact_cfi)
    print('Rejected all low-bit flips, short and extended bodies. Unwrapped control 610 vs 384.')
    print('Prior value 226 vs 230. One-unit zmij alone leaves load order unequal at +11..22.')
    print('Newtype value and both formatter CFIs equal. Frame still 815 vs 791.')
    result['no_counts'] = replay(node, 'split-no-counts')
    result['counts'] = joined = replay(node, 'split-counts-a')
    require(joined == replay(node, 'split-counts-b'), 'two counts links')
    print('Seven units, no counts root 3629 vs 791. With counts root, timestamp 326 vs 336.')
    for row in [*joined['frame_rows'], *joined['rows']]:
        c = row['comparison']
        print(hex(row['target']), c['bytes'], 'bytes', c['raw_equal_bytes'], 'raw',
              c['equal_non_relocation_bytes'], 'outside fields', len(row['fields']), 'fields')
    path = HERE/'records.json'
    data = (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'saved records')
