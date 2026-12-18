"""Compare the time-lock collector's cleanup and exception ranges, without aligning its body."""
import argparse
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, 'research/work-items/RE-012-node115-time-lock-format')
import compare as fmt
import paths
from compare import c, PARENT, DROP, FREE, require, digest, symbol

RESUME = 0x63f0a50
TABLE = 0x3db0dc
HANDLER = PARENT + 0x3d8
CALLS = (0x64e0938, 0x64dfca8, 0x64df9f8, FREE, 0x64e0b18)
TARGET = ((0xd2, 0x2d8, 0x3d8, 0), (0x2d8, 0x402, 0, 0))
CASES = {
    'native': TARGET,
    'collector': ((0xb2, 0x2c1, 0x3c3, 0), (0x2c1, 0x3ed, 0, 0)),
    'inspect_err': ((0xd2, 0x2e8, 0x3e8, 0), (0x2e8, 0x413, 0, 0)),
    'limited': ((0xd2, 0x2d8, 0x3d8, 0), (0x2d8, 0x403, 0, 0)),
}


def read_table(raw, expected):
    require(len(raw) == 20 and raw[:4] == bytes.fromhex('ffff010d')
            and raw[17:] == bytes(3), 'cleanup header or padding')
    pos = 4

    def number():
        nonlocal pos
        value = 0
        for shift in (0, 7):
            require(pos < 17, 'table overrun')
            b = raw[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                require(not shift or b != 0, 'noncanonical integer')
                return value
        raise ValueError('unexpected wide integer')

    rows = []
    while pos < 17:
        start, size, pad, action = (number() for _ in range(4))
        rows.append((start, start + size, pad, action))
    require(tuple(rows) == expected, 'exception interval')
    return rows


def imports(elf, m):
    require(m.read(RESUME, 2) == b'\xff\x25', 'PLT jump')
    slot = RESUME + 6 + struct.unpack('<i', m.read(RESUME + 2, 4))[0]
    require(slot == 0x64ee178, 'PLT slot')
    result = []
    for name, addr, kind, sym in (('.rela.plt', slot, 7, '_Unwind_Resume'),
                                  ('.rela.dyn', CALLS[2], 6, 'bcmp')):
        sec = elf.get_section_by_name(name)
        rel, = [r for r in sec.iter_relocations() if r['r_offset'] == addr]
        obj = elf.get_section(sec['sh_link']).get_symbol(rel['r_info_sym'])
        require((rel['r_info_type'], rel['r_addend'], obj.name, obj['st_shndx']) ==
                (kind, 0, sym, 'SHN_UNDEF'), 'dynamic operand')
        result.append((addr, kind, sym))
    for addr, dest in {CALLS[0]: 0x5cab560, CALLS[1]: 0x16815e0,
                       FREE: 0x635de30, CALLS[4]: 0x150b310}.items():
        require(m.relative[addr] == dest, 'GOT')
        result.append((addr, 8, dest))
    return result


def inspect(key, code, lsda, frame, refs, native, rules):
    rows = read_table(lsda, CASES[key])
    for i in range(len(lsda)):
        bad = bytearray(lsda)
        bad[i] ^= 1
        c.exits.reject(lambda: read_table(bad, CASES[key]))
    (first, stop, pad, _), (_, end, _, _) = rows
    require(end == len(code) and len(frame['rules']) == len(rules) == 16, 'extent')
    for j, ((offset, state), (pc, want)) in enumerate(zip(frame['rules'], rules, strict=True)):
        require(state == want and offset == pc + (0 if j < 8 else pad - 0x3d8), 'CFI')
    md = fmt.Cs(fmt.CS_ARCH_X86, fmt.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(code, 0)}
    require({first, stop, pad}.issubset(ins) and ins[pad-1].mnemonic == 'ret'
            and frame['rules'][-1][0] == pad, 'boundaries')
    calls = []
    for at, i in ins.items():
        if i.mnemonic != 'call':
            continue
        ret = at + i.size
        offset = i.disp_offset or i.imm_offset
        dest = refs[at+offset] if offset else i.op_str
        row, = [r for r in rows if r[0] <= ret-1 < r[1]]
        require(row[0] <= at and ret <= row[1], 'straddling call')
        calls.append((at, ret, dest, row[2]))
    covered = [x for x in calls if x[3]]
    require(tuple(x[2] for x in covered) == CALLS and covered[-1][1] == stop, 'covered calls')
    require([x[2] for x in calls if x[0] >= pad] == [FREE, DROP, RESUME], 'cleanup order')
    tail = code[pad:]
    fields = [(x-pad, d) for x, d in sorted(refs.items()) if x >= pad]
    require([d for _, d in fields] == [FREE, DROP, RESUME], 'pad operands')
    if key == 'collector':
        c.place(tail, HANDLER, fields, native)
        for i in range(len(tail)):
            bad = bytearray(tail)
            bad[i] ^= 1
            c.exits.reject(lambda: c.place(bad, HANDLER, fields, native))
        for pos, _ in fields:
            wrong = [(x, d + int(x == pos)) for x, d in fields]
            c.exits.reject(lambda: c.place(tail, HANDLER, wrong, native))
    elif key != 'native':
        require(len(tail) == len(native)+1 and tail[26:30] == bytes.fromhex('488b3c24')
                and native[26:29] == bytes.fromhex('4c89f7'), 'iterator argument difference')
        c.exits.reject(lambda: c.place(tail, HANDLER, fields, native))
    return dict(frame=frame, table=lsda.hex(), rows=rows, calls=calls, fields=fields,
                pad=tail.hex(), size=len(code), sha256=digest(code))


def rebuilt(key, folder, native, rules, previous):
    obj = c.Objects(folder)
    name = obj.find('spec_from_iter', 'visor_time_lock')
    elf, i, code = obj.text(name)
    frame, table = obj.frame(elf, i, len(code))
    prior = previous['inspect_err' if key == 'limited' else key]
    require(name == prior['symbol'], 'symbol')
    if key != 'limited':
        require(code.hex() == prior['source'], 'earlier comparison')
    links = sorted(obj.links(elf, i).items())
    edges = fmt.EDGES if key != 'collector' else fmt.EDGES[:14]+fmt.EDGES[15:]
    refs = {}
    actual = []
    for (at, (kind, add, sym)), (_, k, a, label), dest in zip(links, prior['source_refs'], edges, strict=True):
        require((kind, add, symbol(elf, sym)) == (k, a, label)
                and code[at:at+4] == bytes(4), 'reference')
        refs[at] = dest
        actual.append((at, kind, add, label))
    count, decoded = fmt.decode(code, 0)
    require(set(decoded) == set(refs), 'field offsets')
    row = inspect(key, code, table, frame, refs, native, rules)
    if key == 'limited':
        row.update(source=code.hex(), relocations=actual, instructions=count)
    return row


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('builds', nargs=6, type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(len({p.resolve() for p in args.builds}) == 6, 'distinct builds')
    prev = Path(fmt.__file__).with_name('evidence.json').read_bytes()
    require(digest(prev) == '09eeac44977bfa54bed5eedaa224a3e79450ecc31361139944e59ca1ef7029f7', 'baseline')
    previous = json.loads(prev)
    m = c.exits.arg.count.rep.readers.Image()
    require(digest(m.data) == previous['sha256'] == c.exits.v.LINK.BASE.TARGET_SHA, 'target')
    elf = c.ELFFile(c.BytesIO(m.data))
    eh = elf.get_section_by_name('.eh_frame')
    fr = previous['collector']['frame']
    require(fr['lsda'] == TABLE and m.fdes[PARENT] == fr['end'] == PARENT+1026, 'native range')
    body = m.read(PARENT, 1026)
    require(body.hex() == previous['collector']['native'], 'native bytes')
    frame = c.unwind(eh, fr['fde']-eh['sh_addr'], len(body), PARENT)
    delta, = struct.unpack_from('<i', bytes.fromhex(frame['raw']), 17)
    require(fr['fde']+17+delta == TABLE, 'LSDA displacement')
    native = body[HANDLER-PARENT:]
    _, refs = fmt.decode(body, PARENT)
    rows = {'native': inspect('native', body, m.read(TABLE, 20), frame, refs, native, frame['rules'])}
    print('RE-012 #3927 node #115', previous['sha256'])
    _, records = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    helpers, entries = {}, {}
    for addr in paths.EDGES:
        end = m.fdes[addr]
        fr, = [f for f in records if f['start'] < end and addr < f['end']]
        require(fr['start'] == addr and fr['end'] == end, 'helper FDE')
        require(fr['lsda'] is None, 'unexpected native LSDA')
        entries[hex(addr)] = dict(fr, **c.unwind(eh, fr['fde'] - eh['sh_addr'], end-addr, addr))
        helpers[addr] = m.read(addr, end - addr)
    main_helpers = None
    for j, key in enumerate(('collector', 'inspect_err', 'limited')):
        a, b = [rebuilt(key, folder, native, frame['rules'], previous)
                for folder in args.builds[2*j:2*j+2]]
        require(a == b, 'repeat')
        parent = a['relocations'] if key == 'limited' else previous[key]['source_refs']
        one, two = [paths.join(m, d, parent, helpers, key == 'limited', entries)
                    for d in args.builds[2*j:2*j+2]]
        require(one == two, 'path helper repeat')
        if key == 'collector':
            main_helpers = one
            a['paths'] = one
        elif key == 'inspect_err':
            require(one == main_helpers, 'path helper agreement')
        else:
            for va in [paths.UTF8, paths.PARSE]:
                for field in ('code', 'relas', 'name'):
                    require(one[hex(va)][field] == main_helpers[hex(va)][field], 'stable helper')
            a['stable_frames'] = {hex(v): one[hex(v)]['frame'] for v in [paths.UTF8, paths.PARSE]}
            a['next_back'] = one[hex(paths.NEXT)]
        rows[key] = a
    for k, r in rows.items():
        print(k, r['size'], 'pad', hex(r['rows'][0][2]), len(r['pad'])//2,
              'covered', *(hex(at) for at, _, _, dest in r['calls'] if dest))
    print('0x5961e08 if-let pad 30 outside RELA, 42 placed, 3 fields')
    print('16 CFI states each, limited has equal PCs, final LSDA endpoint +1')
    print('rejected 80 table changes, 42 code changes, 3 redirects and 2 longer pads')
    print('0x5cab560, 0x5c8e790, 0x16815e0 default 1739 outside RELA, 1835 placed, 24 fields, equal CFI')
    print('limited next_back 994 vs 1041, 14 vs 19 fields, no equality')
    raw = (json.dumps(dict(sha256=previous['sha256'], imports=imports(elf, m), rows=rows,
                           frames=entries, native={hex(k): v.hex() for k, v in helpers.items()}),
                      separators=(',', ':'))+'\n').encode()
    path = Path(__file__).with_name('records.json')
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'record drift')
    print('records', digest(raw))


if __name__ == '__main__':
    main()
