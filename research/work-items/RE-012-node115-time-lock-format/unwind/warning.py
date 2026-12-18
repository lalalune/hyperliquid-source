"""Bound the bad-name report by incoming branches and the end of the LSDA interval."""
import argparse
import json
import struct
from pathlib import Path

from trace import read_table, CASES, PARENT, TABLE, require, digest, c, fmt, symbol

START, STOP = 0x21a, 0x2d8
BLOCK = PARENT + START
DEST = fmt.EDGES[4:11]


def boundaries(code, start, stop):
    md = fmt.Cs(fmt.CS_ARCH_X86, fmt.CS_MODE_64)
    md.detail = True
    jumps = []
    ops = []
    for i in md.disasm(code, 0):
        if i.mnemonic.startswith('j'):
            target = i.operands[0].imm
            require(not start < target < stop, 'interior branch target')
            if target == start:
                jumps.append((i.address, i.mnemonic))
        if start <= i.address < stop:
            ops.append(i)
    require([x[1] for x in jumps] == ['je', 'je', 'jmp', 'jmp', 'jmp']
            and ops[0].address == start and ops[-1].address + ops[-1].size == stop
            and ops[-1].mnemonic == 'call' and all(i.mnemonic in ('mov', 'lea') for i in ops[:-1]),
            'bad-name block')
    return jumps


def attempt(folder, mode, m, native, fields, old):
    obj = c.Objects(folder)
    e, idx, code = obj.text(old['symbol'])
    require(len(code) == 1043, 'collector extent')
    frame, table = obj.frame(e, idx, len(code))
    longer = int(mode == 'array')
    end = 0x2e8 + longer
    expected = ((0xd2, end, 0x3e8, 0), (end, 0x413, 0, 0))
    read_table(table, expected)
    start = 0x22a
    jumps = boundaries(code, start, end)
    body = code[start:end]
    refs = [(at-start, k, a, s) for at, (k, a, s) in sorted(obj.links(e, idx).items())
            if start <= at < end]
    roles = ['String', 'ParseIntError', '.Lanon', '5Short', '.Lanon', '.data.rel.ro.', 'warn']
    records = []
    for (offset, k, add, sym), va, role in zip(refs, DEST, roles, strict=True):
        name = symbol(e, sym)
        require(role in name and add == -4 and k == (9 if role == 'warn' else 2)
                and body[offset:offset+4] == bytes(4), 'operand')
        records.append((offset, k, add, name, va))
        if va in (fmt.STRING, fmt.ERROR, fmt.SHORT):
            helper = old['children'][hex(va)]
            require(name == helper['symbol'] and fmt.literal(e, sym).hex() == helper['source'],
                    'formatter')
        elif va == 0x64b6800:
            raw = fmt.literal(e, sym)
            links = obj.links(e, sym['st_shndx'])
            k2, off, t = links[0]
            path = fmt.literal(e, t)[off:off+24]
            require(list(links) == [0] and k2 == 1 and path == b'probe/visor_time_lock.rs'
                    and struct.unpack('<QQII', raw) == (0, 24, 20, 17), 'probe location')
        elif role == '.Lanon':
            require(fmt.literal(e, sym) == m.read(va, 25 if va == 0x449f96 else 2), 'template')
        else:
            require(m.relative[va] == 0x150b310 and sym['st_shndx'] == 'SHN_UNDEF', 'report')
    pairs = [(r[0], r[-1]) for r in records]
    require(set(fmt.decode(body, 0)[1]) == set(dict(pairs)), 'offsets')
    if longer:
        require(len(body) == 191, 'array size')
        c.exits.reject(lambda: c.place(body, BLOCK, pairs, native))
    else:
        require(pairs == fields, 'field agreement')
        c.place(body, BLOCK, pairs, native)
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            c.exits.reject(lambda: c.place(bad, BLOCK, pairs, native))
        for pos, _ in pairs:
            wrong = [(x, v+int(x == pos)) for x, v in pairs]
            c.exits.reject(lambda: c.place(body, BLOCK, wrong, native))
    return dict(code=code.hex(), edges=records, jumps=jumps, table=table.hex(),
                frame=frame['raw'], path=path.decode(), location=raw.hex())


def main():
    p = argparse.ArgumentParser()
    p.add_argument('folder', type=Path)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    m = c.exits.arg.count.rep.readers.Image()
    require(digest(m.data) == c.exits.v.LINK.BASE.TARGET_SHA, 'digest')
    old = json.loads(Path(fmt.__file__).with_name('evidence.json').read_bytes())['inspect_err']
    body = m.read(PARENT, m.fdes[PARENT]-PARENT)
    require(body.hex() == old['native'] and m.relative[0x64b6800] == 0x43bec9
            and m.read(0x43bec9, 27) == b'node/src/visor_time_lock.rs'
            and struct.unpack('<QII', m.read(0x64b6808, 16)) == (27, 233, 36), 'target')
    read_table(m.read(TABLE, 20), CASES['native'])
    jumps = boundaries(body, START, STOP)
    native = body[START:STOP]
    _, dest = fmt.decode(native, BLOCK)
    require(list(dest.values()) == DEST, 'target references')
    fields = list(dest.items())
    prior = bytes.fromhex(old['source'])[0x22a:0x2e8]
    c.exits.reject(lambda: c.place(prior, BLOCK, fields, native))
    diff = [j for j, (a, b) in enumerate(zip(native, prior, strict=True))
            if a != b and not any(off <= j < off+4 for off in dest)]
    require(len(diff) == 16, 'prior mismatch')
    rows = {}
    for mode in ('fields', 'bytes', 'array'):
        a, b = [attempt(args.folder / f'{mode}-{key}', mode, m, native, fields, old)
                for key in ('A', 'B')]
        require(a == b, 'repeat')
        rows[mode] = a
    require(rows['fields']['code'] == rows['bytes']['code'], 'type ambiguity')
    data = dict(sha256=digest(m.data), native=native.hex(), jumps=jumps, prior=diff, rows=rows)
    raw = (json.dumps(data, separators=(',', ':'))+'\n').encode()
    path = Path(__file__).with_name('warning.json')
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'record drift')
    print('RE-012 #3927 #115', data['sha256'])
    print(hex(BLOCK), hex(PARENT+STOP), '5 branch edges, 162 outside RELA, 190 placed, 7 fields')
    print('Location differs, prior 16 differences, array 191, bool and u8 fields identical')
    print('two builds per mode, 190 mutations and 7 redirects rejected per matching candidate')
    print('warning', digest(raw))


if __name__ == '__main__':
    main()
