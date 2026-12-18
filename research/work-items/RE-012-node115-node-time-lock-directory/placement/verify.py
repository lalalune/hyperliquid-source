"""RE-012 #3927. Time-lock directory placement, Once dispatch and cleanup."""
import argparse
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path('research/work-items')
sys.path.insert(0, str(ROOT / 'RE-012-node115-time-lock-format'))
import compare as fmt
from compare import c, digest, require, symbol

DIR, CALLER = 0x5a69c10, 0x5a69e60
ORIGINAL = ROOT / 'RE-012-node115-node-time-lock-directory'
WAVE = ROOT / 'RE-012-i3927-node-runtime-relocations-wave3'
ONCE = {24: 0x5a353a0, 32: 0x5a2c040}
SLOTS = {0x64e0918: 0x64f06c0, 0x64df6e8: 0x141e3a0, 0x64e0928: 0x1500a60,
         0x64e0940: 0x5c8f4c0, 0x64dfc28: 0x1457050, 0x64e0b18: 0x150b310,
         0x64df9f0: 0x5c87d50, 0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30,
         0x64df830: 0x1680c10, 0x64dffd0: 0x5c9d1a0}
ROWS = [(0, 0xb4, 0, 0), (0xb4, 0xff, 0x225, 0), (0x18c, 0x1ad, 0x210, 0),
        (0x1b5, 0x1b7, 0x225, 0), (0x1b7, 0x21b, 0, 0),
        (0x21b, 0x21d, 0x21f, 1), (0x21d, 0x247, 0, 0)]
reject = c.exits.reject


class Cargo:
    def __init__(self, folder):
        self.deps = folder / 'target/release/deps'

    def glob(self, pattern):
        require(pattern == 'hl.node.*.o', 'node object selector')
        return self.deps.glob('hl-*.node-*.rcgu.o')


def dispatch(data, body):
    require(len(data) == 52 and data[:5] == bytes.fromhex('ff9b2d0127')
            and data[44:] == b'\x7f'+bytes(7), 'action and type table')
    pos = 5

    def read():
        nonlocal pos
        require(pos < 44, 'table overrun')
        value = data[pos]
        pos += 1
        if value >= 128:
            require(pos < 44 and 0 < data[pos] < 128, 'noncanonical ULEB')
            value += (data[pos]-1)*128
            pos += 1
        return value

    rows = []
    while pos < 44:
        start, size, pad, action = (read() for _ in range(4))
        rows.append((start, start+size, pad, action))
    require(rows == ROWS, 'LSDA rows')
    ops = list(fmt.Cs(fmt.CS_ARCH_X86, fmt.CS_MODE_64).disasm(body, DIR))
    starts = {i.address-DIR for i in ops} | {len(body)}
    require(all({a, b, p} <= starts for a, b, p, _ in rows), 'row boundaries')
    calls = []
    for i in ops:
        if i.mnemonic == 'call':
            start = i.address-DIR
            end = start+i.size
            row, = [r for r in rows if r[0] <= end-1 < r[1]]
            require(start >= row[0], 'split call')
            calls.append([start, end, i.op_str, *row[2:]])
    require(len(calls) == 11 and [r[3] for r in calls] ==
            [0, 0x225, 0x225, 0x225, 0x210, 0x225, 0, 0x21f, 0, 0, 0], 'pads')
    return calls


def witnesses(m, elf):
    caller = m.read(CALLER, 2005)
    x = fmt.decode(caller, CALLER)[1]
    require([at for at, d in x.items() if d == DIR] == [0xfc, 0x332], 'caller')
    extra = {28: x[0x1b], 425: x[0x30f], 496: x[0x6e2], 503: x[0x6e9]}
    require(x[0x574] == extra[425] and extra == {
        28: 0x64e0918, 425: 0x64e0b18, 496: 0x64b8050, 503: 0x64b8038}, 'shared refs')
    wave = json.loads((WAVE/'comparison.json').read_bytes())
    require(wave['target_sha256'] == digest(m.data), 'prior target')
    prior = wave['records'][0]
    fields = {r['offset']: int(r['target_va'], 16) for r in prior['placed_relocations']}
    short = b'visor_time_lock'
    pair = short+b'publisher_'+short
    extra[54] = fields[47]-len(short)
    require(m.data.count(pair) == 1 and m.read(extra[54], len(pair)) == pair, 'name pair')
    require(prior['start'] == DIR, 'prior')
    require({r['offset'] for r in prior['relocations']} == set(extra)
            and len(fields) == 18 and not fields.keys() & extra.keys(), 'prior fields')
    require({a: m.relative[a] for a in SLOTS} == SLOTS and m.relative[0x64f06c0] == 0x17785f0
            and m.read(0x64f0710, 4) == b'\x03\0\0\0', 'GOT and lazy cell')
    ro = elf.get_section_by_name('.rodata')
    names = [ro['sh_addr']+x.start() for x in re.finditer(short, ro.data())]
    require(names == [0x435d7c, 0x43bed2, extra[54], fields[47]+10], 'all spellings')
    plt = fields[579]
    slot = plt+6+struct.unpack('<i', m.read(plt+2, 4))[0]
    require(m.read(plt, 2) == b'\xff\x25' and slot == 0x64ee178, 'resume PLT')
    section = elf.get_section_by_name('.rela.plt')
    rel, = [r for r in section.iter_relocations() if r['r_offset'] == slot]
    imp = elf.get_section(section['sh_link']).get_symbol(rel['r_info_sym'])
    require((rel['r_info_type'], rel['r_addend'], imp.name, imp['st_shndx']) ==
            (7, 0, '_Unwind_Resume', 'SHN_UNDEF'), 'resume import')
    return fields, extra, dict(names=names, resume_slot=slot, caller_sha256=digest(caller), caller_edges=x, slots=SLOTS,
                               pair=pair.hex(), prior_fields=fields, remaining=extra)


def location(m, o, e, s, va, file_va, line, column, target_line):
    raw = fmt.literal(e, s)
    (at, (kind, add, t)), = o.links(e, s['st_shndx']).items()
    require((at, kind) == (0, 1) and add >= 0, 'file relocation')
    size = struct.unpack('<QQII', raw)[1]
    path = fmt.literal(e, t)[add:add+size]
    require(len(path) == size and path == m.read(file_va, size) and m.relative[va] == file_va,
            'path')
    require(raw == struct.pack('<QQII', 0, size, line, column)
            and m.read(va, 24) == struct.pack('<QQII', 0, size, target_line, column), 'location')
    return [path.decode(), file_va, raw.hex(), m.read(va, 24).hex()]


def compare(o, m, eh, frames, name, va, targets):
    e, idx, body = o.text(name)
    native = m.read(va, frames[va]['end']-va)
    links = o.links(e, idx)
    require(len(body) == len(native) and set(links) == targets.keys()
            and fmt.decode(native, va)[1] == targets, 'extent or destination')
    rows = []
    for pos, (kind, add, s) in sorted(links.items()):
        dst = targets[pos]
        expected = 9 if dst in SLOTS else 4 if dst in (0x1500b90, 0x63f0a50) else 2
        require((kind, add) == (expected, -4), 'RELA kind/addend')
        rows.append((pos, kind, add, symbol(e, s), dst))
    fields = list(targets.items())
    c.place(body, va, fields, native)
    for at in range(len(body)):
        bad = bytearray(body)
        bad[at] ^= 1
        reject(lambda: c.place(bad, va, fields, native))
    for off in targets:
        reject(lambda: c.place(body, va, list({**targets, off: targets[off]+1}.items()), native))
    for wrong in (body[:-1], body+b'\0'):
        reject(lambda: c.place(wrong, va, fields, native))
    frame = c.metadata(o, e, idx, body, m, eh, frames, va)
    return dict(symbol=name, body=body.hex(), target=native.hex(), refs=rows, unwind=frame,
                raw_equal=sum(a == b for a, b in zip(body, native, strict=True)),
                outside=len(body)-4*len(fields)), e, links


def build(folder, m, eh, frames, prior, extra):
    o = c.Objects(Cargo(folder))
    name = o.find('visor_time_lock9directory')
    row, e, links = compare(o, m, eh, frames, name, DIR, {**prior, **extra})
    body = bytes.fromhex(row['body'])
    require(row['raw_equal'] == 504 and row['outside'] == 491, 'unplaced baseline')
    require(row['body'] == json.loads((ORIGINAL/'compiled.json').read_bytes())['directory']['body'],
            'old object')
    partial = bytearray(body)
    for off, dst in prior.items():
        struct.pack_into('<i', partial, off, dst-DIR-off-4)
    require(partial == (WAVE/'placed.bin').read_bytes()[:583], 'prior placement')
    native = bytes.fromhex(row['target'])
    c.place(partial, DIR, list(extra.items()), native)
    require(sum(x == y for x, y in zip(partial, native, strict=True)) == 567, 'baseline')
    for at, role in [(28, 'config6CONFIG'), (425, 'lu6report')]:
        require(role in symbol(e, links[at][2]), 'shared slot')
    for at, size in [(47, 25), (54, 15), (137, 22), (328, 34), (399, 19)]:
        value = fmt.literal(e, links[at][2])
        require(len(value) == size and value == m.read(({**prior, **extra})[at], size),
                f'literal {at} length {len(value)}')
    # The longer name ends in the exact same string. Address choice matters.
    for alternate in (0x435d7c, 0x43bed2, prior[47]+10):
        require(m.read(alternate, 15) == m.read(extra[54], 15), 'suffix')
        reject(lambda: c.place(partial, DIR, list({**extra, 54: alternate}.items()), native))
    table = bytes.fromhex(row['unwind']['lsda'])
    row['calls'] = dispatch(table, native)
    for i in range(len(table)):
        bad = bytearray(table)
        bad[i] ^= 1
        reject(lambda: dispatch(bad, native))
    row['report'] = location(m, o, e, links[406][2], prior[406], 0x43bec9, 24, 9, 146)
    row['once'] = location(m, o, e, links[503][2], extra[503], 0x44e31f, 219, 20, 219)
    vt = links[496][2]
    raw = fmt.literal(e, vt)
    require(raw == struct.pack('<5Q', 0, 8, 8, 0, 0), 'table layout')
    c.check_table(m, extra[496], raw, ONCE)
    reject(lambda: c.check_table(m, extra[496], raw, {24: ONCE[32], 32: ONCE[24]}))
    methods = o.links(e, vt['st_shndx'])
    require(methods.keys() == ONCE.keys(), 'table fields')
    children = {}
    for at, va in ONCE.items():
        kind, add, sym = methods[at]
        n = symbol(e, sym)
        role = 'vtable.shim' if at == 24 else 'call_once_force'
        require((kind, add) == (1, 0) and role in n, 'callback')
        targets = {86: 0x64b80a0, 92: 0x64df830, 98: 0x64dffd0}
        child, el, refs = compare(o, m, eh, frames, n, va, targets)
        require('unwrap_failed' in symbol(el, refs[92][2])
                and 'panic_poisoned' in symbol(el, refs[98][2]), 'panic edges')
        child['location'] = location(m, o, el, refs[86][2], targets[86], 0x44e31f, 219, 49, 219)
        children[at] = child
    require(children[24]['body'] == children[32]['body']
            and children[24]['target'] != children[32]['target'], 'twins')
    return dict(directory=row, table=raw.hex(), methods=ONCE, callbacks=children)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA, 'target')
    elf = c.ELFFile(c.BytesIO(m.data))
    prior, extra, evidence = witnesses(m, elf)
    eh = elf.get_section_by_name('.eh_frame')
    _, records = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {}
    for va, size in [(DIR, 583), (CALLER, 2005), (ONCE[24], 102), (ONCE[32], 102)]:
        fr, = [r for r in records if r['start'] < va+size and va < r['end']]
        require((fr['start'], fr['end']) == (va, va+size), 'exclusive FDE')
        frames[va] = fr
    require(frames[DIR]['lsda'] == 0x3e8fb8, 'exception table')
    pair = [build(d, m, eh, frames, prior, extra) for d in (args.first, args.second)]
    require(pair[0] == pair[1], 'build drift')
    data = dict(target_sha256=sha, caller_frame=frames[CALLER], **evidence, **pair[0])
    path = Path(__file__).with_name('records.json')
    raw = (json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n').encode()
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'replay')
    print('RE-012 #3927 node #115', sha)
    print('Two builds agree. 0x5a69c10 original 504, prior 567, placed 583/583')
    print('0x3e8fb8 LSDA 52 bytes, 7 rows, 11 calls, 3 nonzero pads')
    for va, row in [(DIR, data['directory'])]+[(v, data['callbacks'][k]) for k, v in ONCE.items()]:
        print(hex(va), 'raw', row['raw_equal'], 'outside', row['outside'],
              'fields', len(row['refs']), 'CFI states', len(row['unwind']['source']['rules']))
    print('Rejected 787 byte mutations, 29 shifted fields, 6 lengths, 52 LSDA mutations,')
    print('swapped callbacks and three alternate addresses with identical text.')
    print('records.json', digest(raw))


if __name__ == '__main__':
    main()
