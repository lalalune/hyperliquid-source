"""Follow the two inline time-lock alerter errors and exceptional drops."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, 'research/work-items/RE-012-node115-node-time-lock-directory/drop')
from trace import Base, GOT, c, controls, digest, fmt, operands, reject, require, symbol, v

CALLER = 0x5a69e60
LSDA = 0x3e8fec
EMPTY, PARSE = 0x4ece1f0, 0x4ece7b0
ROUTES = {
    EMPTY: (0x4ece530, 0x649e448, 0x4ecde40, 72),
    PARSE: (0x4ece3f0, 0x649e508, 0x4ecde90, 64),
}
LAZY, FRAME = 0x582ae20, 0x5b1f490
SITES = {
    0x5a6a4d5: (0x5a6a562, 0), 0x5a6a2ff: (0x5a6a57f, 0),
    0x5a6a16d: (0x5a6a597, 0), 0x5a6a3d2: (0x5a6a5ac, 0),
    0x5a6a17b: (0x5a6a5f3, 0), 0x5a6a3e0: (0x5a6a5f3, 0),
    0x5a6a5a2: (0x5a6a5a6, 1), 0x5a6a5b7: (0x5a6a5bb, 1),
}
# Conditional branches, preserved registers, spill and reloads from #115.
PATHS = {
    0x5a69fe0: '0f84ea0000004885db0f84da040000',
    0x5a6a4c9: 'be18000000488d3dc309edfae8163d46ff4989c74d85ed0f8513fbffffe920fbffff',
    0x5a69ff9: '49c1e5034c89e74c89ee31d2ff159554a7004885db0f84b9000000',
    0x5a6a0cd: '4d89fc4c89642408',
    0x5a6a20e: '0f8409010000',
    0x5a6a2fc: '0fb6f8e8ac4446ff4989c44d85ff740e4c89ef4c89fe31d2ff158651a700',
    0x5a6a31a: '4d89e5488b7424404885f6740b4889ef31d2ff156e51a7004c896c2408',
    0x5a6a597: '4889c3488b7c2408488b07ff10eb6aff15144fa7004889c3488b7c2408488b07ff10eb55ff15ff4ea700',
}


def dispatch(raw, ins):
    require(len(raw) == 116 and raw[:5].hex() == 'ff9b6d0168'
            and raw[109:] == b'\x7f'+bytes(6), 'LSDA layout')
    pos = 5

    def uleb():
        nonlocal pos
        require(pos < 109, 'ULEB bounds')
        value = raw[pos]
        pos += 1
        if value >= 128:
            require(pos < 109 and 0 < raw[pos] < 128, 'ULEB continuation')
            value += (raw[pos]-1)*128
            pos += 1
        return value

    rows = []
    while pos < 109:
        start, size, pad, action = uleb()+CALLER, uleb(), uleb(), uleb()
        end = start+size
        landing = CALLER+pad if pad else 0
        require(start in ins and start < end and (end in ins or end == CALLER+2005)
                and (not rows or start >= rows[-1][1]) and (not pad or landing in ins)
                and action in (0, 1), 'call site')
        rows.append((start, end, landing, action))
    require(len(rows) == 18, 'row count')
    for at, expected in SITES.items():
        op = ins[at]
        row, = [r for r in rows if r[0] <= at+op.size-1 < r[1]]
        require(op.mnemonic == 'call' and row[0] <= at and row[2:] == expected, 'pad')
    return rows


def caller(m, frame):
    body = m.read(CALLER, 2005)
    require(frame['lsda'] == LSDA and frame['end'] == CALLER+len(body), 'caller FDE')
    ins = {i.address: i for i in fmt.Cs(fmt.CS_ARCH_X86, fmt.CS_MODE_64).disasm(body, CALLER)}
    refs = operands(body, CALLER)
    for va, value in PATHS.items():
        require(va in ins and m.read(va, len(value)//2).hex() == value, 'path')
    require(refs[0x5a6a4d6-CALLER] == EMPTY and refs[0x5a6a300-CALLER] == PARSE
            and refs[0x5a6a4d1-CALLER] == 0x93ae98
            and m.read(0x93ae98, 24) == b'no local time lock files', 'two origins')
    for report in (0x5a6a16d, 0x5a6a3d2):
        require(refs[report+2-CALLER] == 0x64e0b18 and m.relative[0x64e0b18] == 0x150b310
                and m.read(report+6, 10).hex() == '488b7c2408488b07ff10', 'normal release')
    for pad in (0x5a6a5a6, 0x5a6a5bb):
        require(refs[pad+2-CALLER] == 0x64df4c0 and m.relative[0x64df4c0] == 0x1680cab, 'double panic')
    raw = m.read(LSDA, 116)
    rows = dispatch(raw, ins)
    for pos in (4, 30, 57, 109):
        bad = bytearray(raw)
        bad[pos] ^= 128
        reject(lambda: dispatch(bad, ins))
    return dict(frame=frame, body=body.hex(), lsda=raw.hex(), rows=rows, sites=SITES)


def build(folder, m, eh, frames):
    o = c.Objects(Base(folder))
    msg, = [n for n in o.functions if '3msg17h' in n and len(o.text(n)[2]) == 51]
    names = {EMPTY: msg, PARSE: o.find('convert..From', '4from17h')}
    rows, tables = {}, {}
    for root, (ctor, table, drop, size) in ROUTES.items():
        for va in (root, ctor, drop):
            e, idx, body = o.text(names[va])
            refs = o.links(e, idx)
            if va == root:
                names[ctor] = symbol(e, refs[37 if root == EMPTY else 29][2])
                require('9construct' in names[ctor], 'constructor edge')
            elif va == ctor:
                t = refs[8][2]
                slots = o.links(e, t['st_shndx'])
                raw = fmt.literal(e, t)
                require(len(raw) == 48 and set(slots) == set(range(0, 48, 8)), 'table')
                methods = {}
                for off, role in zip(sorted(slots), c.ROLES, strict=True):
                    k, add, s = slots[off]
                    name = symbol(e, s)
                    require((k, add) == (1, 0) and role in name, 'method')
                    methods[off] = (m.relative[table+off], name)
                targets = {off: x[0] for off, x in methods.items()}
                c.check_table(m, table, raw, targets)
                require(targets[0] == drop, 'first slot')
                reject(lambda: c.check_table(m, table, raw, {**targets, 0: targets[32]}))
                names[drop] = methods[0][1]
                tables[table] = dict(raw=raw.hex(), methods=methods)
            else:
                require(body.count(bytes([190, size, 0, 0, 0])) == 2, 'release sizes')
            for off, (_, _, s) in refs.items():
                if 'LazyLock' in symbol(e, s):
                    require(names.setdefault(LAZY, symbol(e, s)) == symbol(e, s), 'shared lazy')
    lazy, index, _ = o.text(names[LAZY])
    names[FRAME] = symbol(lazy, o.links(lazy, index)[78][2])
    require('BacktraceFrame' in names[FRAME], 'frame')
    for va, name in names.items():
        e, i, body = o.text(name)
        native = m.read(va, frames[va]['end']-va)
        fields = operands(native, va)
        links = o.links(e, i)
        require(len(body) == len(native) and links.keys() == fields.keys(), 'extent and fields')
        controls(body, va, fields, native)
        refs = []
        for off, (kind, add, s) in sorted(links.items()):
            dst, label = fields[off], symbol(e, s)
            require(add == -4, 'addend')
            if kind == 4:
                require(label == ('_Unwind_Resume' if dst == 0x63f0a50 else names[dst]), 'call')
            elif kind == 9:
                dest, role = GOT[dst]
                require(m.relative[dst] == dest and role in label, 'slot')
            elif va == LAZY:
                require(kind == 2 and dst in (0x93664a, 0x64b0f78)
                        and fmt.literal(e, s) == m.read(dst, len(fmt.literal(e, s))), 'panic')
            else:
                require(kind == 2 and off == 8 and dst in tables
                        and (va, dst) in [(x[0], x[1]) for x in ROUTES.values()], 'dispatch')
            refs.append((off, kind, add, label, dst))
        rows[va] = dict(name=name, body=body.hex(), target=native.hex(), refs=refs,
                        unwind=c.metadata(o, e, i, body, m, eh, frames, va))
    for va, other in [(0x4ecde40, 0x4ecde90), (0x4ecde90, 0x4ecde40)]:
        native = bytes.fromhex(rows[va]['target'])
        reject(lambda: c.place(bytes.fromhex(rows[other]['body']), va,
                               operands(native, va).items(), native))
    return dict(code=rows, tables=tables)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA, 'node #115')
    elf = c.ELFFile(c.BytesIO(m.data))
    eh = elf.get_section_by_name('.eh_frame')
    _, records = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in records}
    parent = caller(m, frames[CALLER])
    a, b = [build(d, m, eh, frames) for d in (args.first, args.second)]
    require(a == b, 'build drift')
    for va in [CALLER, *a['code']]:
        end = frames[va]['end']
        require([r for r in records if r['start'] < end and va < r['end']] == [frames[va]], 'overlap')
    raw = (json.dumps(dict(target_sha256=sha, caller=parent, **a),
                      sort_keys=True, separators=(',', ':'))+'\n').encode()
    path = Path(__file__).with_name('records.json')
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'record drift')
    print('RE-012 #3927 node #115', sha)
    print('records', digest(raw))
    print('Two builds. 0x5a69e60 LSDA 18 rows, 8 selected calls')
    for va, r in a['code'].items():
        body, target = bytes.fromhex(r['body']), bytes.fromhex(r['target'])
        print(hex(va), 'raw', sum(x == y for x, y in zip(body, target, strict=True)),
              'fields', len(r['refs']), 'placed', len(body))


if __name__ == '__main__':
    main()
