"""RE-001 #3906. Two BTreeMap builders, their common bulk push and a ring collector."""
from pathlib import Path
import json
import runpy
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
prior = runpy.run_path('research/work-items/RE-001-foundation-map-promotion/census.py')
v, guard, maps = prior['v'], prior['guard'], prior['maps']
fields, load, unwind = prior['fields'], prior['load'], prior['unwind']
STRINGS, LOCATIONS, check_data = prior['STRINGS'], prior['LOCATIONS'], prior['check_data']
WINDOW_PREFIX = 'node115-twap-build-'
BULK, RING, QUEUE, VECTOR = 0x1d1e010, 0x2366070, 0x23aaf20, 0x23b1160
CASES = {
    BULK: (3134, 'NodeRef::bulk_push', [(QUEUE, 0x23ab001), (VECTOR, 0x23b122b)]),
    RING: (1729, 'Vec::from_iter from VecDeque', [(QUEUE, 0x23aaf4c)]),
    QUEUE: (392, 'BTreeMap::from_iter from VecDeque', [(0x2dc6610, 0x2dc6857)]),
    VECTOR: (370, 'BTreeMap::from_iter from Vec', [(0x2dafe60, 0x2dafec6)]),
}
MALLOC, FREE, ERROR = 0x64df480, 0x64df4a0, 0x64df490
COPY, MOVE, RESUME = 0x64df508, 0x64df568, 0x63f0a50
IMPORTS = {COPY: 'memcpy', MOVE: 'memmove'}
GOT = {MALLOC: 0x6355830, FREE: 0x635de30, ERROR: 0x141e251, 0x64df498: 0x141e264,
       0x64df730: 0x1680e60, 0x64df830: 0x1680c10, 0x64e5528: 0x4f376f0, 0x64e5710: 0x4f3e060}
EDGES = {
    BULK: [COPY, FREE, MALLOC, MALLOC, MALLOC, FREE, FREE, MOVE, MOVE, COPY, MOVE, COPY,
           0x5cd6a8, 0x641fa70, 0x64df730, ERROR, 0x5cd888, 0x641fbd8, 0x64df730, ERROR,
           0x4585c0, 0x641fae8, 0x64df730, ERROR, 0x641fb00, 0x64df830, FREE, FREE, 0x1c57510, RESUME],
    RING: [0x64df498, MALLOC, FREE, FREE, FREE, FREE, FREE, RESUME, FREE],
    QUEUE: [RING, MALLOC, BULK, FREE, 0x26c8c40, ERROR, 0x64e5528, 0x243a630, RESUME],
    VECTOR: [0x22c5c60, MALLOC, BULK, FREE, 0x26c8c40, ERROR, 0x64e5710, 0x243a630, RESUME],
}
ROLES = {**IMPORTS, MALLOC: 'malloc', FREE: 'sdallocx', ERROR: 'handle_alloc_error',
         0x64df498: 'handle_error', 0x64df730: '5panic', 0x64df830: 'unwrap_failed',
         0x64e5528: 'driftsort_main', 0x64e5710: 'driftsort_main', RESUME: '_Unwind_Resume',
         0x1c57510: 'DedupSortedIter', RING: 'SpecFromIter', 0x22c5c60: 'SpecFromIter',
         BULK: 'bulk_push', 0x26c8c40: 'insertion_sort_shift_left', 0x243a630: 'drop_in_placeI'}


def select(objects, a):
    method = {BULK: '9bulk_push', RING: '12SpecFromIter', QUEUE: '9from_iterINt',
              VECTOR: '9from_iterINt'}[a]
    family = {BULK: 'DedupSortedIter', RING: 'vec_deque9into_iter',
              QUEUE: 'vec_deque9into_iter', VECTOR: '3vec9into_iter'}[a]
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if '5Value' in f[0]
                  and method in f[0] and family in f[0]
                  and (a not in (QUEUE, VECTOR) or f[0].startswith("_RINvXs"))
                  and (a == RING or '5btree' in f[0])]
    return obj, fn


# Already registered by RE-001-i3929-tree-word120. Keep the independent comparisons.
EXISTING = {0x23aaf20, 0x23b1160}


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)):
            raise AssertionError()
        if a in EXISTING:
            continue
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc {label}, 128-byte TWAP row model ({a:#x})',
            component='foundation', dependency='rust-alloc', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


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
    cross, hashes = load(root/'a')
    if not (load(root/'b')[1] == hashes):
        raise AssertionError()
    ring, ring_hashes = load(root/'a/ring')
    if not (load(root/'b/ring')[1] == ring_hashes):
        raise AssertionError()
    hashes = dict(cross=hashes, ring=ring_hashes)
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
    for a, (size, method, callers) in CASES.items():
        objects = ring if a == RING else cross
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
        if not (tables['object_lsda'] == tables['target_lsda'] and len(tables['object_lsda']) == {BULK: 104, RING: 32, QUEUE: 56, VECTOR: 56}[a]):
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
            helper, data = [], None
            if dest in LOCATIONS or dest in STRINGS:
                if not (k == 2 and raw[x-3:x] in (bytes.fromhex('488d3d'), bytes.fromhex('488d15'))):
                    raise AssertionError()
                data = check_data(t, obj, s, dest)
                resolved = dest
            else:
                if not (ROLES[dest] in label):
                    raise AssertionError()
                if dest in GOT or dest in IMPORTS:
                    if not (k == 9):
                        raise AssertionError()
                    if dest == COPY and a == BULK and x == 0x837:
                        if not (raw[x-3:x] == bytes.fromhex('4c8b35')):
                            raise AssertionError()
                    elif dest == FREE and a == RING and x in (0x4fd, 0x62b, 0x693):
                        loads = {0x4fd: "4c8b3d", 0x62b: "488b1d", 0x693: "4c8b35"}
                        if not (raw[x-3:x] == bytes.fromhex(loads[x])):
                            raise AssertionError()
                    else:
                        if not (raw[x-2:x] == bytes.fromhex('ff15')):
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
                        if not (helper[0][-1] == (dest in (BULK, 0x1c57510, 0x26c8c40, 0x243a630))):
                            raise AssertionError()
                        if dest == BULK:
                            if not (label.removeprefix('.text.') == records[0]['symbol']):
                                raise AssertionError()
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
    if not (all(r['unwind']['object_cfi'] == r['unwind']['target_cfi'] for r in records)):
        raise AssertionError()
    if not (select(cross, RING)[1][1] != select(ring, RING)[1][1]):
        raise AssertionError()
    print('deque collector lengths in cross-crate and ring builds',
          len(select(cross, RING)[1][1]), len(select(ring, RING)[1][1]))
    report = dict(target_sha256=v.SHA, objects=hashes, records=records)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
