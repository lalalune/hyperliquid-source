"""Resolve the n field in the linked writer delay JSON payload."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
PARENT = Path('research/work-items/RE-012-i3911-writer-drain')
stamp = runpy.run_path(str(PARENT/'timestamp/check.py'))
Image, SHA, WORK, bp, elf, cfi, dest = (stamp[k] for k in
    ('Image', 'SHA', 'WORK', 'bp', 'elf', 'cfi', 'dest'))
require = bp.require
ENTRY, WRITE, FLOAT = 0x4777ad0, 0x4779320, 0x47781a0
GROW, ESCAPE, STATS = 0x4787e90, 0x4778320, 0x4771750
PANIC, COPY, SUB, ADD = 0x64df730, 0x64df508, 0x64df848, 0x64df520
DIGITS, MESSAGE, SER, ITOA = 0x7e17d6, 0x7e178d, 0x6496cc0, 0x6496c90
TEXT = {DIGITS: b''.join(b'%02d' % i for i in range(100)),
        MESSAGE: b'internal error: entered unreachable code'}
SITES = {SER: (b'serde_json', b'/src/ser.rs', 641, 42, b'1.0.152'),
         ITOA: (b'itoa', b'/src/lib.rs', 224, 1, b'1.0.11')}
GOT = {SUB: (0x1681e40, 'panic_const_sub_overflow'), ADD: (0x1681da0, 'panic_const_add_overflow'),
       PANIC: (0x1680e60, 'panicking5panic')}
SPECS = {
    ENTRY: (492, 'serialize_entry', {106: ESCAPE, 179: WRITE, 225: COPY, 256: MESSAGE,
            263: SER, 274: PANIC, 307: GROW, 346: GROW, 382: GROW, 422: GROW, 470: GROW}),
    WRITE: (322, 'Sealed$u20$for$u20$u64', {37: DIGITS, 232: DIGITS, 262: DIGITS,
            299: ITOA, 305: SUB, 312: ITOA, 318: ADD}),
}


def location(im, address, key, rebuilt):
    crate, suffix, line, col, version = SITES[key]
    zero, n, l, c = struct.unpack('<QQII', im.read(address, 24))
    path = im.read(im.slots[address], n)
    tail = b'/'+crate+(b'-'+version if rebuilt else b'')+suffix
    require(not zero and (l, c) == (line, col) and path.endswith(tail), 'panic site')
    return dict(suffix=tail.decode(), line=l, column=c, pointer=im.slots[address])


def replay(node, label):
    result = stamp['replay'](node, label)
    seq = result['sequence']
    h = {b['target']: b for b in seq['helpers']}
    require(h[FLOAT]['source_size'] == 610 and h[FLOAT]['target_size'] == 384, 'float gap')
    if label == 'split-file-a':
        require(h[ENTRY]['source_size'] == 806, 'baseline')
        return h[ENTRY]
    im = Image(WORK/label/'driver')
    rows, _ = entries(node, im, h)
    return dict(target_sha256=SHA, rows=rows, stats=h[STATS], float_gap=h[FLOAT],
                keys=seq['keys'], drain=result['drain']['records'][0]['source_va'])


def entries(node, im, h, specs=SPECS):
    funcs = {a: (s, n) for s, k, _, a, n in elf['symtab'](im.data, im.secs) if k == 2 and n}
    rel = list(struct.iter_unpack('<QQq', im.section('.rela.text')))
    mapped = {t: h[t]['source'] for t in (ESCAPE, GROW, ENTRY, FLOAT)}
    rows = []
    for t, (length, hint, edges) in specs.items():
        a = mapped[t]
        symbol, n = funcs[a]
        require(n == length and hint in symbol and im.fdes[a]['end'] == a+n
                and node.fdes[t]['end'] == t+n, 'FDE and symbol')
        raw, code = node.read(t, n), im.read(a, n)
        fields = [dict(offset=o-a, kind=i & 0xffffffff, addend=d)
                  for o, i, d in rel if a <= o < a+n]
        require([f['offset'] for f in fields] == list(edges), 'field inventory')
        bindings = []
        for f in fields:
            o = f['offset']
            x, y = edges[o], dest(code, a, o)
            kind = 9 if x in GOT or x == COPY else 2 if x in TEXT or x in SITES else 4
            addend = -4
            if t == WRITE and kind == 2:
                section = '.rodata' if x == DIGITS else '.data.rel.ro'
                addend += y-im.secs[section]['addr']
            require(f['kind'] == kind and f['addend'] == addend and dest(raw, t, o) == x
                    and mapped.setdefault(x, y) == y, 'binding '+hex(t)+'+'+str(o))
            edge = dict(offset=o, target=x, source=y)
            if x in GOT:
                v, name = GOT[x]
                w = im.slots[y]
                require(node.slots[x] == v and name in funcs[w][0], 'GOT function')
                edge.update(native=v, linked=w, symbol=funcs[w][0],
                            target_length=node.fdes[v]['end']-v, source_length=funcs[w][1])
            elif x == COPY:
                require(node.slots[x] == im.slots[y] == 'memcpy', 'copy')
            elif x in TEXT:
                data = TEXT[x]
                require(node.read(x, len(data)) == im.read(y, len(data)) == data, 'literal')
                edge.update(text=data.decode())
            elif x in SITES:
                edge.update(native=location(node, x, x, False), linked=location(im, y, x, True))
            bindings.append(edge)

        def accepts(data):
            return (len(data) == n and all(dest(data, t, o) == x for o, x in edges.items())
                    and bp.compare(code, data, fields)['relocation_qualified'])

        require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'extent')
        for i, byte in enumerate(raw):
            require(not accepts(raw[:i]+bytes([byte ^ 1])+raw[i+1:]), 'bit flip')
        unwind = cfi(node, t)
        require(unwind == cfi(im, a) and im.fdes[a]['lsda'] is None
                and node.fdes[t]['lsda'] is None, 'unwind')
        rows.append(dict(target=t, source=a, symbol=symbol, fields=fields, bindings=bindings,
                         target_hex=raw.hex(), source_hex=code.hex(), cfi=unwind,
                         comparison=bp.compare(code, raw, fields)))
    require(len(set(mapped.values())) == len(mapped), 'collapsed referents')
    return rows, mapped


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    require(bp.digest(node.data) == SHA, 'target digest')
    print('RE-012 #3911 Linux x86-64 node #115', SHA)
    result = replay(node, 'split-number-a')
    require(result == replay(node, 'split-number-b'), 'two links')
    result['baseline'] = replay(node, 'split-file-a')
    for row in result['rows']:
        c = row['comparison']
        print(hex(row['target']), c['bytes'], 'bytes', c['raw_equal_bytes'], 'raw',
              c['equal_non_relocation_bytes'], 'outside fields', len(row['fields']), 'bindings')
    print('All position flips and both length changes rejected.')
    print('Baseline 806 vs 492. Float remains 610 vs 384.')
    path = HERE/'records.json'
    data = (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'records')
