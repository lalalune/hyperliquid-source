"""RE-009 #3923. Follow both storage paths of the filtered-map probe."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'filtered', 'research/work-items/RE-009-abci-filtered-map/verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA, fold, r = m.SHA, m.fold, m.probe
TREE, NEXT, DROP, ITER, OPT, DEQUE = 0x4d00af0, 0x4d5f120, 0x4c2f3f0, 0x59ce240, 0x4c2b900, 0x585ba80
FREE, COPY, MOVE, OOM, PANIC = 0x64df4a0, 0x64df508, 0x64df568, 0x64df490, 0x64df730
EDGES = {
    TREE: [COPY, 0x64df480, NEXT, FREE, FREE, FREE, FREE, MOVE, MOVE, COPY, MOVE, COPY,
           OOM, 0x913338, 0x649a468, PANIC, OOM, 0x4585c0, 0x649a4e0, PANIC, 0x913518,
           0x649a5d0, PANIC, OOM, 0x649a4f8, 0x64df830, FREE, 0x4c34ff0, DROP, 0x63f0a50, 0x64df4c0],
    NEXT: [FREE, FREE, COPY],
    DROP: [ITER, FREE, FREE, OPT, 0x63f0a50],
    ITER: [FREE, FREE], OPT: [FREE, FREE], DEQUE: [FREE, FREE],
}
DIRECT = {NEXT: '4next', DROP: 'DedupSortedIter', ITER: 'IntoIter', OPT: 'Option',
          0x4c34ff0: 'base..Value', 0x63f0a50: '_Unwind_Resume'}
GOT = {**r.GOT, PANIC: (0x1680e60, 'panicking5panic'), 0x64df830: (0x1680c10, 'unwrap_failed')}
LITERALS = {0x913338: b'assertion failed: len > 0', 0x4585c0: b'assertion failed: idx < CAPACITY',
            0x913518: b'assertion failed: old_left_len >= count'}
LOCATIONS = {0x649a468: (367, 9), 0x649a4e0: (698, 9), 0x649a5d0: (1538, 13), 0x649a4f8: (240, 77)}


def data(t, obj, sec, va):
    raw = obj.read(sec)
    if va in LITERALS:
        require(raw == LITERALS[va] == t.read(va, len(raw)), 'panic text')
        return dict(text=raw.decode())
    line, col = LOCATIONS[va]
    path = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs'
    p, kind, add, _, s, base = r.prior.fields(obj, sec)[0]
    require(len(r.prior.fields(obj, sec)) == 1 and (p, kind) == (0, 1), 'path relocation')
    require(raw == t.read(va, 24) == struct.pack('<QQII', 0, len(path), line, col), 'location')
    require(obj.read(s)[base+add:base+add+len(path)] == path ==
            t.read(t.relative[va], len(path)), 'node.rs')
    return dict(path=path.decode(), address=hex(t.relative[va]), line=line, column=col)


def measure(t, image, built):
    root, funcs = built
    # Revalidate the parent FDEs before following their exact relocations.
    _, parents = r.measure(t, image, built)
    units, rows, bodies = {m.ROOT: root}, [], bytearray()
    links = []
    for a, pos, va in [(m.ROOT, 0x91, 0x5161b10), (0x5161b10, 0xdd, TREE),
                       (m.ROOT, 0x11c, 0x4ded5a0), (0x4ded5a0, 8, DEQUE)]:
        row, = [x for x in parents if x['start'] == a]
        link, = [x for x in row['bindings'] if x['field'] == pos]
        require(link['destination'] == hex(va), 'parent edge')
        units[va] = funcs[link['symbol']]
        links.append(dict(parent=hex(a), **link))
    for a, targets in EDGES.items():
        unit = units[a]
        code, fields = unit[2:]
        native, edges = t.body(a), r.decoded(t, a)
        relocs = r.prior.rows(fields)
        comparison = compare(code, native, relocs)
        require(len(code) == len(native) and comparison['relocation_qualified'], hex(a))
        require(sorted(edges) == [f[0] for f in fields], 'field offsets')
        linked, bindings = bytearray(code), []
        for (pos, kind, add, ref, sec, off), va in zip(fields, targets, strict=True):
            ins, found = edges[pos]
            symbol = ref.removeprefix('.text.')
            require(va == found and add == -4 and code[pos:pos+4] == bytes(4), ref)
            row = dict(field=pos, address=hex(ins.address), symbol=symbol, operand=hex(va))
            if va in DIRECT:
                require(kind == 4 and ins.mnemonic == 'call' and DIRECT[va] in symbol, ref)
                if va != 0x63f0a50:
                    child = funcs[symbol]
                    require(r.prior.qualifies(child[2], t.body(va), child[3]), 'child')
                    units[va] = child
            elif va in GOT:
                dest, token = GOT[va]
                require(kind == 9 and token in symbol and t.relative[va] == dest, ref)
                row.update(destination=hex(dest))
            elif va in r.LIBC:
                require(kind == 9 and symbol == r.LIBC[va], ref)
            else:
                require(kind == 2 and off == 0 and ins.mnemonic == 'lea', ref)
                row.update(constant=data(t, unit[0], sec, va))
            bindings.append(row)
            struct.pack_into('<i', linked, pos, va-a-pos+add)
        require(linked == native, 'placement')
        src, dst = r.frame(unit), image.frame(a)
        require((src['personality'], dst['personality']) in
                [(None, None), ('rust_eh_personality', '0x5cad7b0')], 'personality')
        status = unwind.cause(dict(src, personality=dst['personality']), dst)
        require(status in ('equal', 'padding') and src['lsda'] == dst['lsda'], 'unwind')
        rows.append(dict(start=a, end=a+len(native), fde=t.fdes[a], symbol=unit[1],
                         source_offset=len(bodies), source_body_sha256=sha(code),
                         target_body_sha256=sha(native), comparison=comparison, relocations=relocs,
                         bindings=bindings, source_frame=src, target_frame=dst, unwind=status))
        bodies.extend(code)
    return bytes(bodies), rows, links


def replay(t, tmp, deps):
    from elftools.elf.elffile import ELFFile
    from io import BytesIO
    elf = ELFFile(BytesIO(t.data))
    names = elf.get_section_by_name('.dynsym')
    slots = {reloc['r_offset']: names.get_symbol(reloc['r_info_sym']).name
             for reloc in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if reloc['r_info_type'] == 6 and reloc['r_offset'] in r.LIBC}
    require(slots == r.LIBC and r.imports(t)[0x63f0a50] == '_Unwind_Resume', 'imports')
    callers = m.xrefs(t)
    base = (m.HERE/'base.rs').read_text()
    image = unwind.Image(t.data)
    def build(name):
        return measure(t, image, r.build(tmp/name, deps, base))
    bodies, rows, links = build('first')
    require((bodies, rows, links) == build('repeat'), 'repeat')
    for row in rows:
        a = row['start']
        size = row['end'] - a
        c = row['comparison']
        print(hex(a), size, 'raw', c['raw_equal_bytes'], 'outside',
              c['equal_non_relocation_bytes'], 'fields', len(row['bindings']),
              'unwind', row['unwind'])
        start = row['source_offset']
        code = bodies[start:start+size]
        rel = row['relocations']
        hits = [b for b,f in t.fdes.items() if f['end']-b == size
                and compare(code, t.body(b), rel)['relocation_qualified']]
        print('hits', list(map(hex, hits)))
        require(sorted(hits) == ([0x24fdd00, a] if a == DEQUE else [a]), 'extent')
        row['hits'] = hits
        native = t.body(a)
        fields = r.decoded(t, a)
        mask = {p+i for p in fields for i in range(4)}
        for p in range(size):
            bad = bytearray(native)
            bad[p] ^= 1
            require(compare(code, bad, rel)['relocation_qualified'] == (p in mask), 'mutation')
            if p in mask:
                off, = [q for q in fields if q <= p < q+4]
                changed = r.operands(t.disassemble(a, bad), a, a+size)
                require(changed[off][1] != fields[off][1], 'operand')
        print(size-len(mask), 'non-field mutations and', len(mask), 'changed targets rejected')
    return bodies, dict(target_sha256=SHA, callers=callers, links=links, records=rows,
                        sources={p: sha((m.HERE/p).read_bytes()) for p in ['base.rs', 'run.rs']})

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = Target()
    require(sha(target.data) == SHA, 'target')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        bodies, report = replay(target, tmp, (args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin', bodies),
                      ('census.json', (json.dumps(report, indent=2, default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name, sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
