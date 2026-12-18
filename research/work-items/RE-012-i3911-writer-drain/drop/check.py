"""Follow both destructor paths from the delay report, including cleanup-only calls."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
PARENT = Path('research/work-items/RE-012-i3911-writer-drain')
lazy = runpy.run_path(str(PARENT/'lazy/check.py'))
Image, SHA, WORK, bp, elf, dest, cfi, flush = (
    lazy[k] for k in ('Image', 'SHA', 'WORK', 'bp', 'elf', 'dest', 'cfi', 'flush'))
parent = lazy['stamp']['parent']
frame = lazy['stamp']['frame']
require = bp.require
DRAIN, DROP, FILE, RECORD, FRAME = 0x47718a0, 0x4770570, 0x14c3950, 0x14c37f0, 0x47744e0
OPTION, FINISH, FREE, CLOSE = 0x4770030, 0x4779700, 0x64df4a0, 0x64dfe78
# Only names change in the parent. Preserve every native address and field.
for pos, hint in [(596, '11report_rows6output5write'), (654, '5Liner6writer')]:
    edges = parent['EDGES']
    edges[pos] = (*edges[pos][:2], hint)

COLD, RETRY, SLICE = 0x1533d60, 0x15be1a0, 0x64df570
DATA = {0x6400488: ('failed to write whole buffer', 23, 0),
        0x64004a0: (flush['LIB']+'std/src/io/mod.rs', 1881, 36)}
IMPORTS = {**lazy['IMPORTS'], 0x64dffc0: 'write'}
BODIES = {
    DROP: (213, 'drop_in_place$LT$location..Writer', 29, {
        13: FILE, 21: 0x1533e80, 41: 0x14c4d00, 61: FINISH, 81: FREE, 90: CLOSE,
        119: FREE, 152: FREE, 161: CLOSE, 175: OPTION, 195: FREE, 203: 0x63f0a50, 209: 0x64df4c0}),
    RECORD: (171, '5inner12write_record', 0, frame['OUTPUT']),
    COLD: (277, 'write_all_cold', 0, {
        42: 0x1533e80, 82: 0x64df508, 115: 0x64dffc0, 122: 0x64dffc8,
        216: RETRY, 249: 0x6400488, 258: 0x64004a0, 273: SLICE}),
    RETRY: (209, 'drop_in_place$LT$std..io..error..Error', 14, flush['DROPS']),
    **lazy['BUFFER'], **lazy['BODIES'],
}
BODIES[FILE] = (354, '5Liner6writer', *BODIES[FILE][2:])
GOT = {**lazy['GOT'], SLICE: flush['CALLS'][SLICE]}
GOT.update({x: (frame['GOT'][x], frame['ROLES'][x]) for x in (0x64e0008, 0x64e0010)})


# The completed writer and its partially initialized storage take different
# unwind paths. The constructor reaches the same optional drop as FILE.
OPEN, PERIOD, ONCE = 0x14c3b30, 0x64efce0, 0x5c87d50
INIT = 0x14c4770
TABLES = {0x63f8e60: {24: 0x14bb880}, 0x63f8670: {24: 0x1560890},
          0x63f8e80: {0: 0x14c4a40, 24: 0x1457040},
          0x63f8d30: {24: 0x14c3f80, 32: 0x14c2030}}
ONCE_EDGES = {36: 0x63f8d98, 42: 0x64df830, 48: 0x64dffd0}
CONSTRUCTION = {
    OPEN: (342, '8location5inner4open', 48, {
        35: 0x64e0028, 64: 0x64e0030, 158: 0x4649ca, 165: 0x63f8e80, 172: 0x63f8e28,
        186: 0x64df6a0, 214: 0x63f8d30, 221: 0x63f8d58, 237: 0x64df9f0, 264: FREE,
        272: 0x14c48d0, 280: 0x64df4c0, 313: 0x63f0a50, 324: FREE, 332: 0x63f0a50,
        338: 0x64df4c0}),
    INIT: (349, '4rate6period', 20, {
        12: 0x464990, 28: 0x64e0040, 48: 0x459718, 73: FREE, 81: 0x459718,
        110: 0x64e0048, 236: FREE, 259: 0x63f8df8, 265: 0x64df830, 283: 0x4649ca,
        290: 0x63f8e60, 297: 0x63f8de0, 313: 0x64df6a0, 337: FREE, 345: 0x63f0a50}),
    0x14bb880: (177, '15ParseFloatError', 0, {
        23: 0x4645ac, 52: 0x459f20, 59: 0x63f8670, 80: 0x64dfad0, 136: 0x46e92e, 157: 0x46e84c}),
    0x1560890: (50, 'Debug$GT$3fmt', 0, {17: 0x46766c, 24: 0x467667}),
    0x14c4a40: (8, 'drop_in_place$LT$anyhow..Error', 0, {}),
    0x1457040: (9, 'Debug$u20$for$u20$anyhow..Error', 0, {5: 0x64dfc18}),
    0x14c3f80: (52, '40call_once', 0, ONCE_EDGES),
    0x14c2030: (52, '15call_once_force', 0, ONCE_EDGES),
    0x1680c30: (82, '13unwrap_failed', 0, {
        35: 0x1687590, 54: 0x1687260, 65: 0x4304a5, 78: 0x64df6b8}),
    ONCE: (540, '4Once4call', 21, {
        45: 0x64e06b8, 52: 0x64dffc8, 278: 0x64e06b8, 300: 0x947eac, 424: 0x64e06b8,
        435: 0x64dffc8, 474: 0x949565, 488: 0x64df6b8, 528: 0x64e06b8, 536: 0x63f0a50}),
    0x1680cab: (20, '16panic_in_cleanup', 0, {7: 0x46e9bd, 16: 0x64e1f28}),
}
GOT.update({0x64e0040: (0x5c9a340, '3env4__var'), 0x64e0048: (0x16876b0, '7FromStr8from_str'),
            0x64dfad0: (0x167d950, '11DebugStruct5field'),
            0x64e0028: (0x15020f0, '13record_writer11ensure_dirs'),
            0x64df6a0: (0x1680c30, '13unwrap_failed'),
            0x64df9f0: (ONCE, '4Once4call'), 0x64dfc18: (0x14566a0, '5debug'),
            0x64df830: (0x1680c10, '13unwrap_failed'),
            0x64dffd0: (0x5c9d1a0, '14panic_poisoned'),
            0x64e1f28: (0x1680e40, '26panic_nounwind_nobacktrace')})
IMPORTS[0x64e06b8] = 'syscall'
TEXT = {0x464990: b'LINER_FLUSH_PERIOD', 0x459718: struct.pack('<d', 60.0),
        0x4645ac: b'ParseFloatError', 0x459f20: b'kind', 0x46e92e: b' }', 0x46e84c: b'}',
        0x46766c: b'Invalid', 0x467667: b'Empty',
        0x4649ca: b'called `Result::unwrap()` on an `Err` value',
        0x949565: b'Once instance has previously been poisoned',
        0x46e9bd: b'panic in a destructor during cleanup'}
CALLBACKS = {0x1687590: 'Display3fmt', 0x1687260: 'Debug'}
SITES = {0x63f8de0: (17, 74), 0x63f8df8: (17, 84),
         0x63f8e28: (28, 38), 0x63f8d58: (219, 20), 0x63f8d98: (219, 49)}
EXTRA_PC = {*TABLES, *TEXT, *SITES, *CALLBACKS, 0x947eac}


def construction_data(im, va, key, source, func):
    if key in TEXT:
        value = TEXT[key]
        require(im.read(va, len(value)) == value, 'constructor literal')
        return value.hex()
    if key == 0x947eac:
        # Once masks the state with 3 before indexing relative i32 entries.
        raw = im.read(va, 16)
        offsets = [va+d-func for d in struct.unpack('<4i', raw)]
        require(offsets == [0x11a, 0x156, 0x1d7, 0x132], 'Once jump table')
        return dict(raw=raw.hex(), offsets=offsets)
    if key in TABLES:
        raw = im.read(va, max(TABLES[key])+8)
        size = 1 if key == 0x63f8e60 else 8
        require(raw == struct.pack('<QQQ', 0, size, size)+bytes(len(raw)-24)
                and [i for i in range(0, len(raw), 8) if va+i in im.slots] == list(TABLES[key]),
                'constructor vtable')
        return dict(header=raw.hex(), entries={i: im.slots[va+i] for i in TABLES[key]})
    if key in (0x63f8de0, 0x63f8df8):
        name = b'joined-3911/rate.rs' if source else b'base/src/liner.rs'
        position = SITES[key]
        if source:
            lines = source.with_name('rate.rs').read_bytes().splitlines()
            (i, line), = [(i, line) for i, line in enumerate(lines)
                          if (b'parse::<f64>()' in line if key == 0x63f8de0 else line.strip() == b'.unwrap()')]
            position = (i+1, line.index(b'unwrap()')+1)
    elif key == 0x63f8e28:
        name = b'joined-3911/location.rs' if source else b'base/src/liner.rs'
        position = SITES[key]
        if source:
            (i, line), = [(i, line) for i, line in enumerate(source.read_bytes().splitlines())
                          if b'ensure_dirs(&path).unwrap()' in line]
            position = (i+1, line.index(b'unwrap()')+1)
    else:
        name = (flush['LIB']+'std/src/sync/once.rs').encode()
        position = SITES[key]
    require(im.read(va, 24) == struct.pack('<QQII', 0, len(name), *position)
            and im.read(im.slots[va], len(name)) == name, 'constructor site')
    return dict(path=name.decode(), position=position)


GATE = 0x154ce40
CALENDAR = {
    GATE: (416, '9FlushGate4tick', {
        74: 0x64e0f70, 165: 0x64e0f78, 273: 0x64e0aa0,
        329: 0x4679d0, 336: 0x4679d8, 343: 0x4679d4}),
    0x15ed960: (545, 'duration_from_seconds', {
        19: 0x4599a0, 25: 0x64e1890, 85: 0x459090, 103: 0x459090,
        131: 0x459360, 164: 0x458d58}),
    0x162a9a0: (354, 'overflowing_add_signed', {
        279: 0x6405848, 285: 0x64df520, 292: 0x6405860, 298: 0x64df520,
        305: 0x64058a8, 311: 0x64df848, 318: 0x6405890, 324: 0x64df848,
        331: 0x6405878, 337: 0x64df520, 344: 0x6405830, 350: 0x64df520}),
    0x16290d0: (556, '8add_days', {
        118: 0x46bcaa, 412: 0x46be3b, 481: 0x6405408, 487: 0x64df848,
        494: 0x64053c0, 500: 0x64df848, 507: 0x6405420, 518: 0x64df620,
        525: 0x64053d8, 539: 0x64df620, 546: 0x64053f0, 552: 0x64df520}),
}
SLOTS = {0x64e0f70: (0x15ed960, 'duration_from_seconds'),
         0x64e0f78: (0x162a9a0, 'overflowing_add_signed'),
         0x64e0aa0: (0x16290d0, '8add_days'), 0x64e1890: (0x63efe40, 'round'),
         0x64df520: (0x1681da0, 'panic_const_add_overflow'),
         0x64df848: (0x1681e40, 'panic_const_sub_overflow'),
         0x64df620: (0x1680cbf, 'panic_bounds_check')}
LITERALS = {0x4679d0: 12, 0x4599a0: 8, 0x459090: 8, 0x459360: 8, 0x458d58: 8,
            0x46bcaa: 401, 0x46be3b: 400}


def calendar(node, link, mapped, symbols, fields):
    rows = []
    for t, (n, hint, edges) in CALENDAR.items():
        a = mapped[t]
        name, length = symbols[a]
        require(n == length and hint in name and node.fdes[t]['end'] == t+n
                and link.fdes[a]['end'] == a+n, 'cadence extent')
        raw, src = node.read(t, n), link.read(a, n)
        masks = fields(a, n)
        require([f['offset'] for f in masks] == list(edges), 'cadence fields')
        for field in masks:
            o = field['offset']
            x, y = edges[o], dest(src, a, o)
            delta = {336: 8, 343: 4}.get(o, 0) if t == GATE else 0
            bias = y-link.secs['.data.rel.ro']['addr'] if x == 0x6405408 else delta
            require(dest(raw, t, o) == x and mapped.setdefault(x, y) == y
                    and field['kind'] == (9 if x in SLOTS else 2)
                    and field['addend'] == bias-4, 'cadence operand')
            field.update(target=x, source=y)
            if x in SLOTS:
                v, role = SLOTS[x]
                u = link.slots[y]
                require(node.slots[x] == v and role in symbols[u][0]
                        and mapped.setdefault(v, u) == u, 'calendar slot')
                field.update(native=v, linked=u, symbol=symbols[u][0])
            elif x-delta in LITERALS:
                size = LITERALS[x-delta]
                value = node.read(x-delta, size)
                require(mapped[x-delta] == y-delta and link.read(y-delta, size) == value, 'literal')
                field.update(data=value.hex())
            else:
                suffix = ('time/mod.rs' if t == 0x162a9a0 else
                          'internals.rs' if x == 0x6405420 else 'date/mod.rs')
                for im, va in ((node, x), (link, y)):
                    ptr, size, line, col = struct.unpack('<QQII', im.read(va, 24))
                    require(ptr == 0 and im.read(im.slots[va], size).endswith(
                        ('/src/naive/'+suffix).encode()), 'Chrono site')
                    site = [suffix, line, col]
                    require(field.setdefault('site', site) == site, 'line/column')
        def accepts(buf):
            return (len(buf) == n and all(dest(buf, t, o) == v for o, v in edges.items())
                    and bp.compare(src, buf, masks)['relocation_qualified'])
        require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'calendar size')
        for i, b in enumerate(raw):
            require(not accepts(raw[:i]+bytes([b ^ 1])+raw[i+1:]), 'calendar flip')
        native, rebuilt = cfi(node, t), cfi(link, a)
        expected = dict(native, program=native['program']+'00000000') if t == 0x162a9a0 else native
        require(rebuilt == expected and node.fdes[t]['lsda'] is link.fdes[a]['lsda'] is None,
                'calendar unwind')
        rows.append(dict(target=t, source=a, symbol=name, fields=masks, target_hex=raw.hex(),
                         source_hex=src.hex(), comparison=bp.compare(src, raw, masks),
                         cfi=[native, rebuilt], rejected_flips=n))
    return rows


def replay(node, label):
    directory = WORK/('split-drop-'+label)
    link = Image(directory/'driver')
    symbols = {a: (s, n) for s, k, _, a, n in elf['symtab'](link.data, link.secs) if k == 2 and n}
    rel = list(struct.iter_unpack('<QQq', link.section('.rela.text')))

    def fields(a, n):
        return [dict(offset=o-a, kind=i & 0xffffffff, addend=d)
                for o, i, d in rel if a <= o < a+n]

    def snapshot(t, a):
        name, n = symbols[a]
        require(link.fdes[a]['end'] == a+n, 'source extent')
        return dict(target=t, source=a, symbol=name, fields=fields(a, n),
                    target_hex=node.read(t, node.fdes[t]['end']-t).hex(), source_hex=link.read(a, n).hex())

    drain, code = parent['compare'](node, link)
    root, = drain['records']
    root['source_hex'] = code.hex()
    mapped = {t: dest(code, root['source_va'], o) for o, t in
              [(481, DROP), (596, FRAME), (654, FILE), (662, 0x1533e80), (682, 0x14c4d00),
               (390, FREE), (1295, 0x63f0a50), (1301, 0x64df4c0), (49, 0x64e0008)]}
    outer = mapped[DROP]
    require(dest(link.read(outer, 213), outer, 13) == mapped[FILE], 'shared accessor')
    if label in ('moved', 'unretained'):
        require(symbols[mapped[FILE]][1] == 566, 'inlined open')
        return snapshot(FILE, mapped[FILE])

    checked = flush['replay'](node, link, (drain, code))
    for row in checked['comparisons']:
        for b in row['bindings']:
            require(mapped.setdefault(b['target'], b['source']) == b['source'], 'shared flush edges')
    require(mapped[0x1538380] == mapped[0x14c4d00], 'merged error')
    # The first link goes through the GOT. The connected report calls directly.
    a = mapped[FRAME]
    gap = snapshot(FRAME, a)
    if label.startswith('report-'):
        require(symbols[a][1] == 791 and link.read(a+577, 1) == b'\xe8'
                and dict(offset=578, kind=4, addend=-4) in gap['fields'], 'direct call')
        mapped[RECORD] = dest(link.read(a, 791), a, 578)
    else:
        require(node.fdes[FRAME]['end'] == FRAME+791 and symbols[a][1] == 816 and
                link.read(a+601, 2) == b'\xff\x15' and
                dict(offset=603, kind=9, addend=-4) in gap['fields'] and
                dest(node.read(FRAME, 791), FRAME, 578) == RECORD, 'record edge')
        gap['record_slot'] = dest(link.read(a, 816), a, 603)
        mapped[RECORD] = link.slots[gap['record_slot']]
        if label in ('file', 'buffered'):
            record = snapshot(RECORD, mapped[RECORD])
            site = dest(bytes.fromhex(record['source_hex']), mapped[RECORD], 148)
            address = link.slots[site]
            name, n = symbols[address]
            require('write_all_cold' in name and n == (565 if label == 'file' else 291)
                    and dict(offset=148, kind=9, addend=-4) in record['fields'], 'cold control')
            return dict(record=record, slot=site, body=snapshot(COLD, address))
    rows = []
    bodies = dict(BODIES)
    if label.startswith('report-'):
        slot = dest(code, root['source_va'], 473)
        require(node.slots[0x64e0020] == OPEN, 'open slot')
        mapped[OPEN] = link.slots[slot]
        bodies.update(CONSTRUCTION)
    for t, (n, hint, lsda_size, targets) in bodies.items():
        if label.startswith('report-') and t == RECORD:
            hint = '11report_rows12write_record'
        a = mapped[t]
        row = snapshot(t, a)
        raw, src = bytes.fromhex(row['target_hex']), bytes.fromhex(row['source_hex'])
        require(len(src) == len(raw) == n and hint in row['symbol'], 'body '+hex(t))
        require(list(targets) == [f['offset'] for f in row['fields']], 'fields '+hex(t))
        for field in row['fields']:
            o = field['offset']
            x, y = targets[o], dest(src, a, o)
            kind = 9 if x in GOT or x in IMPORTS or x == 0x64e0030 else (
                2 if x in lazy['PC32'] or x in DATA or x in EXTRA_PC else 4)
            require(dest(raw, t, o) == x and field['kind'] == kind, 'field '+hex(t)+'+'+str(o))
            if t == INIT and x == 0x4649ca:
                # Both copies are checked against the literal below. Retain
                # the duplicate as a layout gap, never a second native address.
                require(mapped[x] != y and y not in mapped.values(), 'distinct unwrap text')
            else:
                require(mapped.setdefault(x, y) == y, 'binding '+hex(t)+'+'+str(o))
            if field['addend'] != -4:
                section = '.text' if kind == 4 or x in CALLBACKS or x in (0x1500960, 0x5c810e0) else (
                    '.rodata' if x in lazy['STRINGS'] or x in TEXT or x == 0x947eac else '.data.rel.ro')
                require(kind != 9 and link.secs[section]['addr']+field['addend']+4 == y, 'addend')
            field.update(target=x, source=y)
            if x in GOT:
                v, role = GOT[x]
                u = link.slots[y]
                require(node.slots[x] == v and role in symbols[u][0] and
                        mapped.setdefault(v, u) == u, 'slot')
                field.update(native=v, linked=u, symbol=symbols[u][0],
                             lengths=[node.fdes[v]['end']-v, symbols[u][1]])
                if x in (0x64e0028, 0x64e0040):
                    size = 210 if label in ('report-dir-a', 'report-dir-b', 'report-env-a', 'report-env-b') else 209
                    joined = label in ('report-env-a', 'report-env-b') and x == 0x64e0040
                    expected = [210, size] if x == 0x64e0028 else [489, 489 if joined else 519]
                    require(field['lengths'] == expected, 'helper lengths')
                    field['lookup' if joined else 'unmatched'] = snapshot(v, u)
            elif x == 0x64e0030:
                cell = link.slots[y]
                require(node.slots[x] == PERIOD and mapped.setdefault(PERIOD, cell) == cell
                        and node.read(PERIOD, 16) == link.read(cell, 16) == struct.pack('<QII', 0, 3, 0)
                        and node.slots[PERIOD] == 0x14c4770, 'period')
                init = link.slots[cell]
                require(mapped.setdefault(INIT, init) == init, 'initializer')
                field.update(cell=[PERIOD, cell], initializer=[INIT, init])
            elif x in CALLBACKS:
                require(CALLBACKS[x] in symbols[y][0] and y in link.fdes and x in node.fdes,
                        'format callback')
                field.update(symbol=symbols[y][0])
            elif x in EXTRA_PC:
                field.update(native=construction_data(node, x, x, None, t),
                             linked=construction_data(link, y, x, directory/'location.rs', a))
                for pos, method in TABLES.get(x, {}).items():
                    address = link.slots[y+pos]
                    require(node.slots[x+pos] == method and mapped.setdefault(method, address) == address,
                            'constructor methods')
            elif x in DATA:
                field.update(value=DATA[x], native=flush['constant'](node, x, DATA[x]),
                             linked=flush['constant'](link, y, DATA[x]))
            elif x in IMPORTS:
                require(node.slots[x] == link.slots[y] == IMPORTS[x], 'import')
                field.update(name=node.slots[x])
            elif x == 0x63f0a50:
                field.update(native=node.unwind(x), linked=link.unwind(y))
            elif x not in bodies and x not in (0x1533e80, 0x1538380, 0x14c4d00):
                field.update(native=lazy['static_data'](node, x, x, None),
                             linked=lazy['static_data'](link, y, x, directory/'location.rs'))

        def accepts(buf):
            return (len(buf) == n and all(dest(buf, t, o) == x for o, x in targets.items())
                    and bp.compare(src, buf, row['fields'])['relocation_qualified'])

        require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'extent '+hex(t))
        if t in (DROP, COLD, OPEN):
            swaps = ((61, OPTION), (175, FINISH)) if t == DROP else (
                (42, FINISH), (216, 0x14c4d00), (115, 0x64dffc8), (249, 0x64004a0))
            if t == OPEN:
                swaps = ((272, OPTION), (272, DROP), (165, 0x63f8d30), (214, 0x63f8e80))
            for offset, wrong in swaps:
                changed = bytearray(raw)
                struct.pack_into('<i', changed, offset, wrong-(t+offset+4))
                require(bp.compare(src, bytes(changed), row['fields'])['relocation_qualified']
                        and not accepts(bytes(changed)), 'wrong cleanup path')
            row['rejected_redirects'] = swaps
        for i, byte in enumerate(raw):
            require(not accepts(raw[:i]+bytes([byte ^ 1])+raw[i+1:]), 'flip')
        native, rebuilt = cfi(node, t), cfi(link, a)
        expected = dict(rebuilt, program=rebuilt['program']+'00000000') if t == FINISH else rebuilt
        if t == lazy['PANIC'] and not label.startswith('report-'):
            require(rebuilt == dict(native, program=native['program']+'00000000'), 'panic padding')
        else:
            require(native == expected, 'unwind '+hex(t))
        tables = []
        for im, va, side in [(node, t, 'target'), (link, a, 'source')]:
            fde = im.fdes[va]
            require(bool(lsda_size) == (fde['lsda'] is not None), 'LSDA presence')
            if lsda_size:
                p = fde['cie']+19
                require(im.slots[p+struct.unpack('<i', im.read(p, 4))[0]] ==
                        root['unwind'][side]['personality'], 'personality')
                table = im.read(fde['lsda'], lsda_size)
                if t == INIT:
                    require(table[:4] == bytes([255, 255, 1, 15]) and table[19] == 0, 'period LSDA')
                elif t == OPEN:
                    require(table[:5].hex() == 'ff9b290122' and table[39:] == b'\x7f'+bytes(8),
                            'constructor actions')
                elif t in (DROP, FINISH, lazy['PANIC']):
                    require(table[:2] == b'\xff\x9b' and table[2]+4 == lsda_size and table[3] == 1
                            and table[5+table[4]:] == b'\x7f'+bytes(lsda_size-6-table[4]), 'action')
                else:
                    require(table[:4] == bytes([255, 255, 1, lsda_size-4]), 'LSDA header')
                tables.append(table.hex())
        require(len(set(tables)) <= 1, 'LSDA')
        row.update(cfi=[native, rebuilt], lsda=tables[:1], rejected_flips=n,
                   comparison=bp.compare(src, raw, row['fields']))
        rows.append(row)
    if label.startswith('report-'):
        rows.extend(calendar(node, link, mapped, symbols, fields))
    require(mapped[RETRY] == mapped[0x1538380] == mapped[0x14c4d00]
            and len(mapped) == len(set(mapped.values()))+2, 'error aliases')
    require(len({node.read(t, 209) for t in (RETRY, 0x1538380, 0x14c4d00)}) == 3,
            'distinct native error functions')
    return dict(drain=root, caller=drain['caller'], frame=gap, rows=rows,
                flush=checked['comparisons'], mapping=mapped)


def connected(node, suffix):
    unified = runpy.run_path(str(PARENT/'unified/check.py'))
    for stamp in (unified['seconds']['stamp'], unified['cleanup']['stamp']):
        edges = stamp['parent']['EDGES']
        edges[654] = (*edges[654][:2], '5Liner6writer')
        stamp['frame']['ROLES'][FILE] = '5Liner6writer'
        edges[473] = (*edges[473][:2], '8location5inner4open')
    edges = parent['EDGES']
    original = edges[473]
    try:
        edges[473] = (*original[:2], '8location5inner4open')
        stream = replay(node, 'report-'+suffix)
    finally:
        edges[473] = original
    stream['tables'] = {**TABLES, PERIOD: {0: INIT}}
    result = unified['linked'](node, suffix, stream)
    # Preserve the retry alias and the full independently checked output path.
    # Count every physical FDE in the graph but only one representative
    # per instruction sequence for the implementation comparison.
    link = Image(WORK/('split-drop-report-'+suffix)/'driver')
    relocs = {o for o, _, _ in struct.iter_unpack('<QQq', link.section('.rela.text'))}
    groups = {}
    for row in result['summary']:
        t, a, n = row['target'], row['source'], row['bytes']
        target, code = bytearray(node.read(t, n)), bytearray(link.read(a, n))
        offsets = tuple(i for i in range(n) if a+i in relocs)
        require(len(offsets) == row['fields'], 'twin fields')
        for pos in offsets:
            target[pos:pos+4] = code[pos:pos+4] = bytes(4)
        require(target == code, 'twin instructions')
        groups.setdefault((bytes(code), offsets), []).append(row)
    twins = sorted(sorted(r['target'] for r in group) for group in groups.values() if len(group) > 1)
    require(twins == [[0x14c2030, 0x14c3f80], [0x14c4d00, 0x4775060]], 'twin groups')
    unique = [min(group, key=lambda r: r['target']) for group in groups.values()]
    counts = dict(bodies=len(unique), raw_bodies=sum(r['raw'] == r['bytes'] for r in unique),
                  **{key: sum(r[key] for r in unique) for key in ('bytes', 'raw', 'fields')})
    counts['outside'] = counts['bytes'] - 4*counts['fields']
    result.update(twins=twins, without_twins=counts)
    print('Distinct normalized implementations', counts)
    print('Constructor +272 and accessor +204 share 0x14c48d0. Four redirects rejected.')
    if suffix in ('env-a', 'env-b'):
        print('Unmatched ensure_dirs 210/210, env extent 489/489. Split literal', result['split_literal'])
    else:
        length = 210 if suffix in ('dir-a', 'dir-b') else 209
        print(f"Unmatched ensure_dirs {length}/210, env 519/489. Split literal", result['split_literal'])
    result['output'] = stream
    del result['stream']
    return result


def control(node, label):
    link = Image(WORK/('split-drop-report-'+label)/'driver')
    symbols = {a: (s, n) for s, k, _, a, n in elf['symtab'](link.data, link.secs) if k == 2 and n}
    reloc = {o: (i & 0xffffffff, d) for o, i, d in struct.iter_unpack('<QQq', link.section('.rela.text'))}
    a, = [a for a, (s, _) in symbols.items() if '11report_rows5drain17h' in s]
    path = [(DRAIN, 1305, '5drain', 596, 596)]
    if label == 'no-string':
        path += [(FRAME, 815, '6output5write', 82, 102),
                 (0x4779470, 316, '11collect_str', None, None)]
    else:
        path += [(FRAME, 791, '6output5write', 341, 341),
                 (0x4776230, 2988, '11collect_seq', 1063, 1063),
                 (0x4771750, 326, 'report_rows..Delay', 76, 76),
                 (0x4777ad0, 393, 'serialize_entry', None, None)]
    rows = []
    for i, (t, n, role, off, pos) in enumerate(path):
        name, length = symbols[a]
        require(role in name and length == n and link.fdes[a]['end'] == a+n, 'control extent')
        src, raw = link.read(a, n), node.read(t, node.fdes[t]['end']-t)
        rows.append(dict(target=t, source=a, symbol=name, target_hex=raw.hex(), source_hex=src.hex(),
                         native_field=off, source_field=pos))
        if pos is not None:
            kind, addend = reloc[a+pos]
            rows[-1].update(kind=kind, addend=addend)
            expected = dest(src, a, pos)-link.secs['.text']['addr']-4 if (
                label == 'no-string' and t == DRAIN) else -4
            require(src[pos-1] == raw[off-1] == 232 and (kind, addend) == (4, expected)
                    and dest(raw, t, off) == path[i+1][0], 'control edge')
            a = dest(src, a, pos)
    return rows


if __name__ == '__main__':
    node = Image(Path('artifacts/node/115/hl-node'))
    require(bp.digest(node.data) == SHA, 'digest')
    print('RE-012 #3911 transport Linux x86-64 node #115', SHA)
    result = replay(node, 'a')
    require(result == replay(node, 'b'), 'two links')
    for label in ('moved', 'unretained', 'file', 'buffered'):
        result[label] = replay(node, label)
    rows = [result['drain'], *(r for r in result['rows'] if r['target'] != RETRY),
            result['flush'][0], result['flush'][2]]
    require(len({r.get('source', r.get('source_va')) for r in rows}) == len(rows), 'folded source')
    for r in rows:
        c = r['comparison']
        print(hex(r.get('target', r.get('start'))), c['bytes'], c['raw_equal_bytes'],
              c['non_relocation_bytes'], len(r.get('fields', r.get('relocations'))))
    print('distinct', len(rows), *(sum(r['comparison'][k] for r in rows)
          for k in ('bytes', 'raw_equal_bytes', 'equal_non_relocation_bytes')))
    print('Both links agree. Rejected normal-to-cleanup and cleanup-to-normal redirections.')
    print('Shared flush. Three error destinations counted once. Four cold redirects rejected.')
    print('cold 277 vs 565 (File) and 291 (no Stream::write_all root), excluded')
    print('frame 791 vs 816, moved and unretained accessors 354 vs 566, excluded')
    report = connected(node, 'a')
    require(report == connected(node, 'b'), 'connected links')
    for row in report['summary']:
        print(hex(row['target']), hex(row['source']), row['bytes'], row['raw'], row['fields'])
    print('Both connected links agree. Each displaced callee rejected.')
    result.update(target_sha256=SHA, report=report,
                  no_string=control(node, 'no-string'), no_result=control(node, 'no-result'))
    print('Without to_string root: frame 815, collect_str 316.')
    print('Without Vec result root: frame 791, integer entry 393 vs 492.')
    path = HERE/'records.json'
    data = (json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n').encode()
    if sys.argv[1:] == ['--write']:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'records')
