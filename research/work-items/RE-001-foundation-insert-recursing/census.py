"""RE-001 #3906. Static, complete recursive insertion and the immediate caller."""
from pathlib import Path
import json
import runpy
import struct
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
prior = runpy.run_path(str(ROOT/'research/work-items' / 'RE-001-foundation-map-promotion/census.py'))
v, guard, maps = prior['v'], prior['guard'], prior['maps']
unwind, fields = prior['unwind'], prior['fields']
WINDOW_PREFIX = 'node115-foundation-insert-recursing-'
INSERT, ENTRY, DROP, TWIN = 0x1c71700, 0x26def20, 0x1c5cef0, 0x26b08f0
CASES = {INSERT: (3727, 'insert_recursing', [(ENTRY, 0x26def6e)])}
CHECKS = {**CASES, ENTRY: (390, 'insert_entry', [(0x2dc17f0, 0x2dc1b00)])}
GOT = {**prior['GOT'], 0x64df570: 0x16817e0}
IMPORTS, RESUME = prior['IMPORTS'], prior['RESUME']
ROLES = {**prior['ROLES'], 0x64df570: 'slice_index_fail', INSERT: 'insert_recursing',
         DROP: 'drop_in_placeNt', TWIN: 'drop_in_placeNt'}
STRINGS = {0x4585c0: b'assertion failed: idx < CAPACITY',
           0x5cd7d1: b'assertion failed: edge.height == self.node.height - 1',
           0x5cd7a9: b'assertion failed: src.len() == dst.len()',
           0x5cd71b: b'assertion failed: edge.height == self.height - 1'}
LOCATIONS = {0x641fb90: (1027, 9), 0x641fb60: (1232, 35), 0x641fb78: (1299, 36),
             0x641fb48: (1876, 5), 0x641faa0: (416, 46), 0x641fb00: (240, 77),
             0x641fad0: (694, 9), 0x641fae8: (698, 9), 0x641fab8: (670, 9)}
EDGES = {
    INSERT: [
        0x64df508, 0x64df508, 0x64df568, 0x64df508, 0x64df568, 0x64df508, 0x64df480, 0x64df508,
        0x64df508, 0x64df568, 0x64df508, 0x64df508, 0x64df508, 0x64df508, 0x64df568, 0x64df568,
        0x64df508, 0x64df568, 0x64df480, 0x64df508, 0x64df508, 0x64df568, 0x64df568, 0x64df508,
        0x64df568, 0x64df508, 0x64df508, 0x64df508, 0x64df480, 0x64df508, 0x64df508, 0x5cd7d1,
        0x641fb90, 0x64df730, 0x641fb60, 0x64df570, 0x641fb78, 0x64df570, 0x64df490, 0x5cd7a9,
        0x641fb48, 0x64df730, 0x641fb60, 0x64df570, 0x64df490, 0x641faa0, 0x64df830, 0x64df490,
        0x641fb00, 0x64df830, 0x641fad0, 0x5cd71b, 0x641fae8, 0x4585c0, 0x64df730, 0x64df4a0,
        0x1c5cef0, 0x64df4c0, 0x1c5cef0, 0x64df4c0, 0x1c5cef0, 0x64df4a0, 0x1c5cef0, 0x64df4c0,
        0x64df4c0, 0x1c5cef0, 0x64df4c0, 0x1c5cef0, 0x64df4a0, 0x1c5cef0, 0x63f0a50, 0x64df4c0,
        0x64df4c0,
    ],
    ENTRY: [
        0x1c71700, 0x64df480, 0x64df508, 0x64df508, 0x64df490, 0x4585c0, 0x641fab8, 0x64df730,
        0x1c5cef0, 0x64df4c0, 0x26b08f0, 0x63f0a50, 0x64df4c0,
    ],
}


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc {label}, u64 key and 168-byte record ({a:#x})',
            component='foundation', dependency='rust-alloc', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def load(path):
    paths = sorted(path.glob('probe.probe.*.rcgu.o'))
    if not (paths):
        raise AssertionError()
    return [v.state.Obj(p) for p in paths], {p.name: v.sha(p.read_bytes()) for p in paths}


def select(objects, a, model='6Record'):
    (o, f), = [(o, f) for o in objects for f in o.funcs
               if ('insert_recursing' in f[0]) == (a == INSERT)
               and '12insert_entry' in f[0] and model in f[0]]
    return o, f


def check_data(t, objects, obj, sym, dest):
    if not obj.referent(sym, 0):
        (obj, sym), = [(o, s) for o in objects for s in o.st.iter_symbols()
                       if s.name == sym.name and isinstance(s['st_shndx'], int)]
    j, off, _ = obj.referent(sym, 0)
    data = obj.bytes(j)
    if not (off == 0 and t.read(dest, len(data)) == data):
        raise AssertionError()
    if dest in STRINGS:
        if not (data == STRINGS[dest] and not obj.relocs.get(j)):
            raise AssertionError()
        return data.decode()
    file = b'map/entry.rs' if dest == 0x641faa0 else b'node.rs'
    path = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/' + file
    if not (data == struct.pack('<QQII', 0, len(path), *LOCATIONS[dest])):
        raise AssertionError()
    (pos, (kind, ref, add)), = obj.relocs[j].items()
    if not ((pos, kind, add) == (0, 1, 92 if dest == 0x641faa0 else 0)):
        raise AssertionError()
    start = ref['st_value'] + add
    if not (path == obj.bytes(ref['st_shndx'])[start:start+len(path)] == t.read(t.rel[dest], len(path))):
        raise AssertionError()
    return dict(filename=path.decode(), pointer=t.rel[dest], line_column=LOCATIONS[dest])


def check_drop(objects, label, t, dest, frame):
    (o, f), = [(o, f) for o in objects for f in o.funcs if f[0] == label]
    doc = json.loads((ROOT/'research/work-items'/'RE-001-foundation-bulk-cleanups/census.json').read_bytes())
    rec, = [r for r in doc['records'] if r['start'] == dest]
    if not (doc['target_sha256'] == v.SHA and v.sha(f[1]) == rec['source_body_sha256']):
        raise AssertionError()
    if not (fields(f) == rec['relocations']):
        raise AssertionError()
    u = unwind(o, f, t, frame)
    if not (u['object_cfi'] == u['target_cfi'] and u['object_lsda'] == u['target_lsda']):
        raise AssertionError()
    raw = t.read(dest, len(f[1]))
    if not ([guard['rel32'](raw, dest, x) for x, *_ in f[2]] == [r['destination'] for r in rec['references']]):
        raise AssertionError()
    return dict(sha256=v.sha(f[1]), unwind=u)


def check_caller(objects, entry, t, index):
    # Cross-reference only. The first-party caller is outside this lane.
    a = 0x2dc17f0
    doc = json.loads((ROOT/'research/work-items/RE-001-foundation-insert-2dc17f0/census.json').read_bytes())
    rec, = [r for r in doc['records'] if r['start'] == a]
    (o, f), = [(o, f) for o in objects for f in o.funcs
               if 'L1Map' in f[0] and '6RecordE6insert' in f[0]]
    if not (doc['target_sha256'] == v.SHA and v.sha(f[1]) == rec['source_body_sha256']):
        raise AssertionError()
    if not (fields(f) == rec['relocations'] and t.fde[a]-a == len(f[1]) == 1110):
        raise AssertionError()
    raw = t.read(a, len(f[1]))
    if not (v.sha(raw) == rec['target_body_sha256']):
        raise AssertionError()
    stats = v.compare(f[1], raw, fields(f))
    if not (stats['relocation_qualified'] and stats['raw_equal_bytes'] == 1007):
        raise AssertionError()
    tables = unwind(o, f, t, index[a])
    if not (tables['object_cfi'] == tables['target_cfi'] and tables['object_lsda'] == tables['target_lsda']):
        raise AssertionError()
    children = []
    for (x, kind, symbol, add), dest in zip(f[2], rec['destinations'], strict=True):
        if not (guard['rel32'](raw, a, x) == dest):
            raise AssertionError()
        if dest == ENTRY:
            if not ((x, kind, add, symbol.name) == (0x311, 4, -4, entry)):
                raise AssertionError()
        if kind != 4 or dest == RESUME:
            continue
        label = symbol.name or o.sections[symbol['st_shndx']].name
        if not symbol.name:
            # Resolve section-local calls only within their own object.
            result = maps['child'](t, [o], label, dest)
        else:
            result = maps['child'](t, objects, label, dest)
        print('outer', hex(a+x-1), hex(dest), result)
        children.append((a+x-1, dest, label, result))
    return dict(start=a, source_body_sha256=v.sha(f[1]), children=children, unwind=tables)


def main(root):
    if not (__debug__ and not (root/'a').samefile(root/'b')):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA == guard['DIGEST']):
        raise AssertionError()
    print('RE-001 #3906 node #115', v.SHA)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print('Python', sys.version.split()[0], 'pyelftools', v.elftools.__version__,
          'capstone', guard['capstone'].__version__)
    objects, hashes = load(root/'a')
    if not (load(root/'b')[1] == hashes):
        raise AssertionError()
    print('equal objects', hashes)
    frames = v.eh_frame_records(t.raw)[1]
    index = {f['start']: f for f in frames}
    with Path('artifacts/node/115/hl-node').open('rb') as file:
        elf = v.ELFFile(file)
        sec = elf.get_section_by_name('.text')
        text, base = sec.data(), sec['sh_addr']
        slot = RESUME+6+v.i32(t.read(RESUME, 6), 2)
        r, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == slot]
        if not (r['r_info_type'] == 7 and r['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume'):
            raise AssertionError()
        print('unwind import', hex(slot))
        for slot, symbol in IMPORTS.items():
            r, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == slot]
            if not (r['r_info_type'] == 6 and r['r_addend'] == 0):
                raise AssertionError()
            if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == symbol):
                raise AssertionError()
            print('import', hex(slot), symbol)
    bindings, records, blob = {}, [], b''
    for a, (size, method, callers) in CHECKS.items():
        obj, fn = select(objects, a)
        name, code, reloc, _, _ = fn
        frame = index[a]
        if not (len(code) == size and a+size == t.fde[a] == frame['end']):
            raise AssertionError()
        raw, rels = t.read(a, size), fields(fn)
        stats = v.compare(code, raw, rels)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        sites = guard['incoming'](text, base, a, frames)
        if not ([(s['caller'], s['site']) for s in sites] == callers):
            raise AssertionError()
        if not (all(s['opcode'] == 'call' for s in sites)):
            raise AssertionError()
        print(hex(a), size, method, 'raw', stats['raw_equal_bytes'], 'calls', sites)
        tables = unwind(obj, fn, t, frame)
        if not (tables['object_lsda'] == tables['target_lsda'] and len(tables['object_lsda']) == {INSERT: 264, ENTRY: 96}[a]):
            raise AssertionError()
        if not (tables['object_cfi'] == tables['target_cfi']):
            raise AssertionError()
        print('unwind', tables)
        edges = EDGES[a]
        twins = guard['twins'](text, base, code, rels, frames)
        if not ([twin['start'] for twin in twins if twin['slots'] == edges] == [a]):
            raise AssertionError()
        if not (len(twins) == 1):
            raise AssertionError()
        print('layout peers', [hex(twin['start']) for twin in twins])
        refs = []
        for (x, k, s, add), dest in zip(reloc, edges, strict=True):
            label = s.name or obj.sections[s['st_shndx']].name
            if not (add == -4 and bindings.setdefault(label, dest) == dest):
                raise AssertionError()
            if not (guard['rel32'](raw, a, x) == dest):
                raise AssertionError()
            helper, data = [], None
            if dest in LOCATIONS or dest in STRINGS:
                if not (k == 2 and raw[x-3:x] in (bytes.fromhex('488d3d'), bytes.fromhex('488d15'), bytes.fromhex('488d0d'))):
                    raise AssertionError()
                data = check_data(t, objects, obj, s, dest)
                resolved = dest
            else:
                if not (ROLES[dest] in label):
                    raise AssertionError()
                if dest in GOT or dest in IMPORTS:
                    if not (k == 9):
                        raise AssertionError()
                    if raw[x-2:x].hex() != 'ff15':
                        if not (dest in IMPORTS and raw[x-3:x].hex() in (
                            '488b1d', '488b2d', '4c8b2d', '488b05', '4c8b0d')):
                            raise AssertionError()
                    resolved = IMPORTS.get(dest) or t.rel[dest]
                    if not (resolved == GOT.get(dest, IMPORTS.get(dest))):
                        raise AssertionError()
                    if not (dest in IMPORTS or resolved in index):
                        raise AssertionError()
                else:
                    if not (k == 4 and raw[x-1] == 0xe8):
                        raise AssertionError()
                    resolved = dest
                    if dest != RESUME:
                        if not (dest in index):
                            raise AssertionError()
                        helper = maps['child'](t, objects, label, dest)
                        if not (len(helper) == 1):
                            raise AssertionError()
                        if not (helper[0][-1]):
                            raise AssertionError()
                        if dest == INSERT:
                            if not (label == records[0]['symbol']):
                                raise AssertionError()
                        else:
                            if not (dest in (DROP, TWIN)):
                                raise AssertionError()
                            data = check_drop(objects, label, t, dest, index[dest])
            refs.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helper, data=data))
            print(hex(x), k, hex(dest), resolved, ROLES.get(dest), helper, data)
        spans = list(zip([0]+[x+4 for x, *_ in reloc], [x for x, *_ in reloc]+[size]))

        def accepts(b):
            return len(b) == size and all(b[l:h] == code[l:h] for l, h in spans) and all(
                guard['rel32'](b, a, x) == d for (x, *_), d in zip(reloc, edges, strict=True))

        if not (accepts(raw)):
            raise AssertionError()
        if not (not any(accepts(b) for b in [raw[:-1], raw+b'\0', t.read(a-1, size), t.read(a+1, size)])):
            raise AssertionError()
        for i in range(size*8):
            bad = bytearray(raw)
            bad[i//8] ^= 1 << (i%8)
            if not (not accepts(bad)):
                raise AssertionError()
        for x, *_ in reloc:
            bad = bytearray(raw)
            bad[x] ^= 1
            if not (v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)):
                raise AssertionError()
        print('rejected shifts and length +/-1, bit mutations', size*8, 'redirects', len(rels))
        records.append(dict(start=a, end=a+size, frame=frame, symbol=name, callers=sites,
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=len(blob),
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables))
        blob += code
    controls, alt_hashes = load(root/'control')
    negative = {}
    for a, size in ((INSERT, 3662), (ENTRY, 296)):
        _, alt = select(controls, a)
        if not (len(alt[1]) == size != CHECKS[a][0]):
            raise AssertionError()
        negative[hex(a)] = dict(size=size, sha256=v.sha(alt[1]), relocations=fields(alt))
        print('import limit 10', hex(a), size, v.sha(alt[1]))
    # A different layout can reproduce both callers while missing their shared destructor.
    layouts, layout_hashes = load(root/'layout')
    misses = []
    for a in CHECKS:
        _, alt = select(layouts, a, '5Value')
        _, good = select(objects, a)
        if not (alt[1] == good[1] and fields(alt) == fields(good)):
            raise AssertionError()
        for (x, k, sym, add), dest in zip(alt[2], EDGES[a], strict=True):
            if dest in (DROP, TWIN):
                miss, = maps['child'](t, layouts, sym.name, dest)
                if not (tuple(miss[1:]) == (432, 185, False)):
                    raise AssertionError()
                misses.append((a+x-1, dest, sym.name, miss))
    if not (len(misses) == 9):
        raise AssertionError()
    print('alternative layout retains both functions but misses all nine drop calls', misses)
    outer = check_caller(objects, records[1]['symbol'], t, index)
    # The caller is already registered by harness-rematch-05.
    report = dict(target_sha256=v.SHA, objects=hashes, records=records[:1], caller=records[1],
                  control=negative, control_objects=alt_hashes, layout_objects=layout_hashes,
                  layout_misses=misses, outer=outer)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
