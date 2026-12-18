"""Bind both delay drain landing pads to their actual Rust destructors."""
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
TABLE, EVENT, NEXT, UNWRAP = 0x47700a0, 0x4770350, 0x4766510, 0x1680c10
FREE, FAIL, PANIC = 0x64df4a0, 0x64df830, 0x64df730
SITES = {0x64963c8: (600, 48), 0x64963f8: (198, 39)}
MESSAGE = 0x46e992
PATH = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
SPECS = {
    TABLE: (500, 'report_rows..Table', {195: FREE, 275: FREE, 309: NEXT, 336: FREE, 359: NEXT, 494: FREE}),
    EVENT: (500, 'report_rows..Event', {196: FREE, 275: FREE, 309: NEXT, 336: FREE, 359: NEXT, 494: FREE}),
    NEXT: (938, 'dying_next', {394: FREE, 454: FREE, 856: FREE, 904: FREE,
                              911: 0x64963c8, 917: FAIL, 926: 0x64963f8, 932: FAIL}),
    UNWRAP: (25, 'unwrap_failed', {10: MESSAGE, 21: PANIC}),
}


def site(im, va, expected):
    zero, n, line, col = struct.unpack('<QQII', im.read(va, 24))
    require(zero == 0 and n == len(PATH) and im.read(im.slots[va], n) == PATH
            and (line, col) == expected, 'sysroot location')
    return dict(path=PATH.decode(), pointer=im.slots[va], line=line, column=col)


def replay(node, label):
    r = stamp['replay'](node, label)
    link = Image(WORK/label/'driver')
    root, = r['drain']['records']
    functions = {a: (sym, n) for sym, kind, _, a, n in elf['symtab'](link.data, link.secs)
                 if kind == 2 and n}
    rel = list(struct.iter_unpack('<QQq', link.section('.rela.text')))
    mapped = {}
    calls = []
    for item in root['bindings']:
        t, s = item['target'], item['source']
        if t in (TABLE, EVENT, NEXT, FREE):
            require(mapped.setdefault(t, s) == s, 'drain sharing')
            calls.append(item)
    require([(b['offset'], b['target']) for b in calls if b['target'] != FREE] ==
            [(1000, NEXT), (1047, NEXT), (1269, TABLE), (1287, EVENT)], 'drain callers')
    require(mapped[TABLE] != mapped[EVENT], 'merged drops')
    rows = []
    for t, (n, hint, edges) in SPECS.items():
        a = mapped[t]
        name, size = functions[a]
        require(size == n and hint in name and link.fdes[a]['end'] == a+n
                and node.fdes[t]['end'] == t+n, 'boundary '+hex(t))
        code, raw = link.read(a, n), node.read(t, n)
        if t in (TABLE, EVENT):
            head = '4c8b37' if t == TABLE else '4c8b7710'
            require(raw[17:].startswith(bytes.fromhex(head+'4c89f048f7d87145')), 'table base')
        fields = [dict(offset=o-a, kind=i & 0xffffffff, addend=d)
                  for o, i, d in rel if a <= o < a+n]
        require([f['offset'] for f in fields] == list(edges), 'relocations '+hex(t))
        bindings = []
        for f in fields:
            o = f['offset']
            x, y = edges[o], dest(code, a, o)
            kind = 4 if x == NEXT else 9 if x in (FREE, FAIL, PANIC) else 2
            addend = y-link.secs['.rodata']['addr']-4 if x == MESSAGE else -4
            require(f['kind'] == kind and f['addend'] == addend and dest(raw, t, o) == x
                    and mapped.setdefault(x, y) == y, 'operand '+hex(t)+'+'+str(o))
            edge = dict(offset=o, target=x, source=y)
            if kind == 9:
                v, u = node.slots[x], link.slots[y]
                require(mapped.setdefault(v, u) == u, 'inconsistent GOT')
                if x == FREE:
                    require(v == 0x635de30 and '_rjem_sdallocx' in functions[u][0], 'free')
                if x == FAIL:
                    require(v == UNWRAP, 'unwrap')
                if x == PANIC:
                    require(v == 0x1680e60 and 'panic' in functions[u][0], 'panic')
                edge.update(native=v, linked=u, symbol=functions[u][0],
                            target_size=node.fdes[v]['end']-v, linked_size=functions[u][1])
            elif x in SITES:
                edge.update(native=site(node, x, SITES[x]), linked=site(link, y, SITES[x]))
            elif x == MESSAGE:
                text = b'called `Option::unwrap()` on a `None` value'
                require(node.read(x, 43) == link.read(y, 43) == text, 'unwrap message')
                edge.update(text=text.decode())
            bindings.append(edge)

        def accepts(data):
            return (len(data) == n and all(dest(data, t, p) == v for p, v in edges.items())
                    and bp.compare(code, data, fields)['relocation_qualified'])

        require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'extent')
        for i, byte in enumerate(raw):
            require(not accepts(raw[:i]+bytes([byte ^ 1])+raw[i+1:]), 'flip')
        if t in (TABLE, EVENT):
            other = EVENT if t == TABLE else TABLE
            require(not bp.compare(code, node.read(other, n), fields)['relocation_qualified'],
                    'wrong drop accepted')
        native, built = cfi(node, t), cfi(link, a)
        lsda = None
        if t == NEXT:
            matched = label in ('split-unified-a', 'split-unified-b', 'split-drop-report-a', 'split-drop-report-b',
                                'split-drop-report-dir-a', 'split-drop-report-dir-b',
                                'split-drop-report-env-a', 'split-drop-report-env-b')
            padding = '' if matched else '00000000'
            require(built == dict(native, program=native['program']+padding), 'CFI padding')
            for im, va, side in ((node, t, 'target'), (link, a, 'source')):
                fde = im.fdes[va]
                ptr = fde['cie']+19
                require(im.slots[ptr+struct.unpack('<i', im.read(ptr, 4))[0]] ==
                        root['unwind'][side]['personality'], 'personality')
                lsda = im.read(fde['lsda'], 20).hex()
                require(lsda == 'ffff0110008c0700008c070da807009907110000', 'LSDA')
        else:
            require(native == built and node.fdes[t]['lsda'] is None
                    and link.fdes[a]['lsda'] is None, 'CFI '+hex(t))
        rows.append(dict(target=t, source=a, symbol=name, fields=fields, bindings=bindings,
                         target_hex=raw.hex(), source_hex=code.hex(), target_cfi=native,
                         source_cfi=built, lsda=lsda, comparison=bp.compare(code, raw, fields)))
    require(len(set(mapped.values())) == len(mapped), 'collapsed referents')
    return dict(target_sha256=SHA, drain=root['source_va'], calls=calls, rows=rows)


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    require(bp.digest(node.data) == SHA, 'target')
    print('RE-012 #3911 Linux x86-64 node #115', SHA)
    result = replay(node, 'split-file-a')
    require(result == replay(node, 'split-file-b'), 'two links')
    for row in result['rows']:
        c = row['comparison']
        print(hex(row['target']), c['bytes'], 'bytes', c['raw_equal_bytes'], 'raw',
              c['equal_non_relocation_bytes'], 'outside fields', len(row['fields']), 'bindings')
    print('Both reversed drops, all position flips and both length changes rejected.')
    path = HERE/'records.json'
    data = (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'records')
