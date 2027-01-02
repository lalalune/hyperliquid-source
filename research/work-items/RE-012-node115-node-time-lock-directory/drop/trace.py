"""RE-012 #3927. Trace the directory's wrapped I/O error through both table families."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, 'research/work-items/RE-012-node115-node-time-lock-directory')
from placement import verify as v
from placement.verify import c, digest, fmt, reject, require, symbol

GOT = {
    0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df490: (0x141e251, 'handle_alloc_error'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df4b0: (0x5ca84b0, '5ErrorNtNt'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
    0x64df6b8: (0x1680e80, 'panic_fmt'),
    0x64df6e8: (0x141e3a0, 'format_inner'),
    0x64df700: (0x1689750, 'Debug3fmt'),
    0x64df720: (0x167fa70, 'Formatter3pad'),
    0x64dfc18: (0x14566a0, '5debug'),
    0x64e00b8: (0x5c8afb0, 'Backtrace7capture'),
}
IDS = {0x451f00, 0x455710, 0x454fa0, 0x453f40}
OWNED, LITERAL = 0x63fa198, 0x63fa1c8
WRAP = 0x1500b90


class Base(v.Cargo):
    def glob(self, pattern):
        return sorted(self.deps.glob('hl-*.base-*.rcgu.o'))


def operands(code, va):
    # Capstone 5 reports disp_size 2 for the 66 prefix. This SSE instruction
    # has a four-byte RIP displacement after its 66 0f 74 05 opcode/ModRM.
    if va in (0x14cba20, 0x14cbc60):
        require(code[4:8] == bytes.fromhex('660f7405'), 'pcmpeqb')
        refs = {8: va+12+int.from_bytes(code[8:12], 'little', signed=True)}
    else:
        refs = fmt.decode(code, va)[1]
    for ins in fmt.Cs(fmt.CS_ARCH_X86, fmt.CS_MODE_64).disasm(code, va):
        if ins.bytes[0] == 0xe9:
            dst = int(ins.op_str, 16)
            if not va <= dst < va+len(code):
                refs[ins.address+1-va] = dst
    return refs


def controls(body, va, refs, native):
    items = list(refs.items())
    c.place(body, va, items, native)
    for i in range(len(body)):
        bad = bytearray(body)
        bad[i] ^= 1
        reject(lambda: c.place(bad, va, items, native))
    for pos, dst in items:
        shifted = list({**refs, pos: dst+1}.items())
        reject(lambda: c.place(body, va, shifted, native))
    for bad in (body[:-1], body+b'\0'):
        reject(lambda: c.place(bad, va, items, native))


def trace(folder, m, eh, frames, prior, extra):
    directory = v.build(folder, m, eh, frames, prior, extra)['directory']
    edge, = [r for r in directory['refs'] if r[0] == 251]
    o = c.Objects(Base(folder))
    require(edge == (251, 4, -4, o.find('ensure_dirs28'), WRAP), 'promoted wrapper')
    code, data, got = {}, {}, set()
    visited = set()

    def constant(e, s, va, width=None):
        raw = fmt.literal(e, s)
        if width:
            require(len(raw) >= width, 'constant too short')
            raw = raw[:width]
        native = m.read(va, len(raw))
        require(bool(raw) and (raw != native) == (va in IDS), f'data {va:#x}')
        if va in IDS:
            require(len(raw) == 16, 'TypeId')
        slots = {}
        for off, (kind, add, target) in o.links(e, s['st_shndx']).items():
            require((kind, add, s['st_value']) == (1, 0, 0) and off+8 <= len(raw), 'pointer')
            dst = slots[off] = m.relative[va+off]
            if dst in frames:
                visit(symbol(e, target), dst)
            else:
                constant(e, target, dst)
        if slots:
            c.check_table(m, va, raw, slots)
            for k in slots:
                reject(lambda: c.check_table(m, va, raw, {**slots, k: slots[k]+1}))
        row = dict(source=raw.hex(), target=native.hex(), slots=slots)
        require(data.setdefault(va, row) == row, 'inconsistent data')

    def visit(name, va):
        if (name, va) in visited:
            return
        visited.add((name, va))
        e, i, body = o.text(name)
        native = m.read(va, frames[va]['end']-va)
        links = o.links(e, i)
        refs = operands(native, va)
        require(len(native) == len(body) and refs.keys() == links.keys(), f'extent/fields {va:#x}')
        controls(body, va, refs, native)
        edges = []
        for pos, (kind, add, s) in sorted(links.items()):
            dst, label = refs[pos], symbol(e, s)
            edges.append((pos, kind, add, label, dst))
            require(add == -4, 'addend')
            if kind == 9:
                expected, role = GOT[dst]
                require(role in label and m.relative[dst] == expected, 'GOT')
                got.add(dst)
            elif kind == 4 and dst == 0x63f0a50:
                require(label == '_Unwind_Resume', 'resume import')
            elif kind == 4 or (kind == 2 and dst in frames):
                visit(label, dst)
            else:
                require(kind == 2, 'PC32')
                constant(e, s, dst, 16 if 'object_downcast' in name else None)
        unwind = c.metadata(o, e, i, body, m, eh, frames, va)
        row = dict(body=body.hex(), target=native.hex(), refs=edges, unwind=unwind,
                   raw_equal=sum(x == y for x, y in zip(body, native, strict=True)),
                   outside=len(body)-4*len(refs), symbols=[name])
        if va in code:
            old = code[va]
            require(all(old[k] == row[k] for k in ('body', 'target', 'refs')), 'alias conflict')
            old['symbols'].append(name)
        else:
            code[va] = row

    visit(edge[3], WRAP)
    require(got == GOT.keys() and IDS <= data.keys(), 'incomplete traversal')
    require(len(code) == 43 and len(visited) == 47, 'function count')
    for va, drop in [(OWNED, 0x14cb790), (LITERAL, 0x14cb660)]:
        row = data[va]
        require(row['slots'][0] == drop and set(row['slots']) == set(range(0, 48, 8)), 'dispatch')
        other = 0x14cb660 if va == OWNED else 0x14cb790
        reject(lambda: c.check_table(m, va, bytes.fromhex(row['source']), {**row['slots'], 0: other}))
    require(data[0x454c30]['source'] != data[0x4503e0]['source'], 'downcasts')
    wrapper = bytes.fromhex(code[WRAP]['target'])
    require(wrapper[56:61] == bytes.fromhex('488d742410')
            and wrapper[66:74] == bytes.fromhex('4889c3488d7c2408')
            and wrapper[79:82] == bytes.fromhex('4889d8'), 'aligned arguments and saved result')
    formatter = code[0x150d950]
    require(bytes.fromhex(formatter['target'])[:11] == bytes.fromhex('4889f24889fef6c2017521')
            and [r[-1] for r in formatter['refs']] == [0x64df6e8, 0x14cbdd0, 0x14cbe40],
            'even format or literal tail')
    for release, size, pad in [(0x14cb790, 80, 66), (0x14cb660, 72, 45)]:
        row = code[release]
        body = bytes.fromhex(row['target'])
        require(body.count(bytes([0xbe, size, 0, 0, 0])) == 2, 'two releases')
        require(bytes.fromhex(row['unwind']['lsda']) == bytes([
            255, 255, 1, 8, 17, 5, pad, 0, 22, len(body)-22, 0, 0]), 'lazy drop cleanup')
        require(row['refs'][0][-1] == 0x1553950, 'lazy drop')
    for va, table in [(0x14cc590, OWNED), (0x14cbfc0, LITERAL)]:
        require(code[va]['refs'][0][-1] == table, 'constructor')
    native = bytes.fromhex(directory['target'])
    require(native[255:260] == bytes.fromhex('4889442408'), 'save wrapper result')
    for off, pad in [(437, 549), (539, 543)]:
        require(native[off-8:off+2] == bytes.fromhex('488b7c2408488b07ff10')
                and any(r[0] == off and r[3] == pad for r in directory['calls']), 'drop')
    code[v.DIR] = directory
    return dict(code=code, data=data, got=GOT)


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
    prior, extra, _ = v.witnesses(m, elf)
    eh = elf.get_section_by_name('.eh_frame')
    _, records = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in records}
    a, b = [trace(d, m, eh, frames, prior, extra) for d in (args.first, args.second)]
    require(a == b, 'build drift')
    for va in a['code'] | dict.fromkeys(v.ONCE.values()):
        end = frames[va]['end']
        require([r for r in records if r['start'] < end and va < r['end']] == [frames[va]], 'overlap')
    result = dict(target_sha256=sha, **a)
    raw = (json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n').encode()
    path = Path(__file__).with_name('records.json')
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'record drift')
    print('RE-012 #3927 node #115', sha)
    print('records', digest(raw))
    rows = a['code'].values()
    print('Two builds, unique FDEs', len(rows), 'bytes', sum(len(r['body'])//2 for r in rows),
          'raw bodies', sum(r['body'] == r['target'] for r in rows),
          'raw bytes', sum(r['raw_equal'] for r in rows), 'outside RELA', sum(r['outside'] for r in rows),
          'fields', sum(len(r['refs']) for r in rows))
    print('Data objects', len(a['data']), 'pointers', sum(len(r['slots']) for r in a['data'].values()))
    for va, row in sorted(a['data'].items()):
        if row['source'] != row['target']:
            print('TypeId mismatch', hex(va), row['source'], row['target'])


if __name__ == '__main__':
    main()
