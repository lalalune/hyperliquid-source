"""RE-001 #3906. Bulk loader, sorted iterator cleanups and unkeyed record drops."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
prior = runpy.run_path('research/work-items/RE-001-foundation-map-promotion/census.py')
v, guard, maps = prior['v'], prior['guard'], prior['maps']
fields, load, unwind = prior['fields'], prior['load'], prior['unwind']
WINDOW_PREFIX = 'node115-bulk-cleanups-'
BULK, SET, ITER, RECORD, PEER = 0x1d34940, 0x1c59de0, 0x1c577e0, 0x1c5cef0, 0x26b08f0
CASES = {
    BULK: (2616, 'alloc NodeRef::bulk_push, 96-byte set row', {0x23a3320: [0x23a33fc]}),
    SET: (80, 'core drop_in_place DedupSortedIter, set row', {BULK: [0x1d35363]}),
    ITER: (94, 'core drop_in_place DedupSortedIter, counted sender row', {0x1d090e0: [0x1d09a29]}),
    RECORD: (185, 'core drop_in_place unkeyed 168-byte record', {
        ITER: [0x1c57816, 0x1c5782b],
        0x1c71700: [0x1c724c4, 0x1c724e4, 0x1c724ff, 0x1c7251c, 0x1c7253c, 0x1c72559, 0x1c72576],
        0x1d090e0: [0x1d09668, 0x1d099d6, 0x1d09a07, 0x1d09a1f],
        0x26def20: [0x26df080]}),
    PEER: (185, 'core drop_in_place unkeyed 168-byte record, second copy',
           {0x1d090e0: [0x1d09310], 0x26def20: [0x26df093]}),
}
MALLOC, FREE, ERROR, PANIC = 0x64df480, 0x64df4a0, 0x64df490, 0x64df4c0
RESUME, OWNER, QUEUE, COUNT = 0x63f0a50, 0x24716c0, 0x64e4cb0, 0x64e4ca8
GOT = {**prior['GOT'], QUEUE: 0x5a8b950, COUNT: 0x5a8c0f0}
CHILDREN = {RECORD: (0x1c54130, 0x1c5ffc0), PEER: (0x26a8640, 0x26b76b0)}
EDGES = {
    BULK: [OWNER, MALLOC, MALLOC, MALLOC, 0x28286e0, OWNER, 0x1cbef10, 0x5cd6a8,
           0x641fa70, 0x64df730, ERROR, ERROR, 0x4585c0, 0x641fae8, 0x64df730, ERROR,
           0x641fb00, 0x64df830, OWNER, PANIC, FREE, OWNER, PANIC, OWNER, SET, RESUME, PANIC],
    SET: [0x28286e0, OWNER, OWNER, RESUME, PANIC],
    ITER: [0x2825260, RECORD, RECORD, RESUME, PANIC],
}
ROLES = {**prior['ROLES'], OWNER: '5Owner', 0x28286e0: '8IntoIter', 0x2825260: '8IntoIter',
         SET: '15DedupSortedIter', RECORD: 'drop_in_placeNt', 0x1cbef10: '15bulk_steal_left',
         0x2cdb600: '2Tx', QUEUE: '5Queue', COUNT: '9AtomicU64'}
for addr, (tail, head) in CHILDREN.items():
    ROLES.update({tail: '4Tail', head: '4Head'})
    EDGES[addr] = [0x2cdb600, QUEUE, COUNT, tail, head, QUEUE, COUNT, tail, head,
                   RESUME, PANIC, PANIC, PANIC, PANIC]


def select(objects, a):
    tags = {BULK: ('9bulk_push', '5Value'), SET: ('drop_in_place', 'DedupSortedIter', '5Value'),
            ITER: ('drop_in_place', 'DedupSortedIter', '6Record')}
    need = tags.get(a, ('drop_in_placeNt', '6Record'))
    result, = [(o, f) for o in objects for f in o.funcs if all(s in f[0] for s in need)]
    return result


# Already registered by RE-001-i3929-dedup-wide. Keep the independent comparisons.
EXISTING = {0x1c577e0}


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)):
            raise AssertionError()
        if a in EXISTING:
            continue
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'), label=f'{label} ({a:#x})',
            component='foundation', dependency='rust-alloc' if a == BULK else 'rust-core',
            target='node115', start=a, end=a+n, target_body_sha256=row['target_body_sha256'],
            evidence=evidence, source=dict(path=code, encoding='binary', offset=row['source_offset'],
            length=n, body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def controls(root, sets, records):
    results = {}
    for mode, a, size, clean in [('plain', BULK, 3355, sets), ('single', BULK, 3407, sets),
                                 ('record/control', RECORD, 179, records)]:
        objects, hashes = load(root/mode)
        _, alt = select(objects, a)
        if not (len(alt[1]) == size != CASES[a][0]):
            raise AssertionError()
        other = SET if a == BULK else ITER
        fn = select(objects, other)[1]
        ref = select(clean, other)[1]
        if not (fn[1] == ref[1] and fields(fn) == fields(ref)):
            raise AssertionError()
        if a == RECORD:
            if not (alt[1] == select(clean, a)[1][1][:179]):
                raise AssertionError()
        print(mode, 'miss', hex(a), size, 'unchanged iterator cleanup', len(fn[1]))
        results[mode] = dict(objects=hashes, start=a, length=size, body=alt[1].hex(),
                             relocations=fields(alt), cleanup_sha256=v.sha(fn[1]))
    return results


def check_set(t, objects):
    # Trace the transparent owner's tail transfer separately from its callers.
    owner, = [f for o in objects for f in o.funcs if '5Owner' in f[0] and '4Drop4drop' in f[0]]
    if not (len(owner[1]) == 5 and owner[1][0] == 0xe9):
        raise AssertionError()
    (x, k, s, add), = owner[2]
    if not ((x, k, add) == (1, 4, -4) and 'SetValZST' in s.name):
        raise AssertionError()
    child, = [f for o in objects for f in o.funcs if f[0] == s.name]
    raw = t.read(OWNER, t.fde[OWNER]-OWNER)
    if not (len(child[1]) == len(raw) == 730):
        raise AssertionError()
    stats = v.compare(child[1], raw, fields(child))
    print('set drop via wrapper', stats)
    return dict(wrapper=owner[1].hex(), symbol=s.name, body=child[1].hex(),
                comparison=stats, relocations=fields(child))


def references(t, objects, obj, fn, a, raw, index):
    refs, bindings = [], {}
    for (x, k, s, add), d in zip(fn[2], EDGES[a], strict=True):
        label = s.name or obj.sections[s['st_shndx']].name
        if not (add == -4 and bindings.setdefault(label, d) == d):
            raise AssertionError()
        if not (guard['rel32'](raw, a, x) == d):
            raise AssertionError()
        resolved, helper, data = d, [], None
        if d in prior['LOCATIONS'] or d in prior['STRINGS']:
            if not (k == 2 and raw[x-3:x].hex() in ('488d3d', '488d15')):
                raise AssertionError()
            data = prior['check_data'](t, obj, s, d)
        elif d in GOT:
            if not (ROLES[d] in label and k == 9 and raw[x-2:x].hex() == 'ff15'):
                raise AssertionError()
            resolved = t.rel[d]
            if not (resolved in index and resolved == GOT[d]):
                raise AssertionError()
        else:
            tail = (a in CHILDREN and x == 0x4c) or (a == SET and x == 0x21) or (a == ITER and x == 0x37)
            if not (ROLES[d] in label and k == 4 and raw[x-1] == (0xe9 if tail else 0xe8)):
                raise AssertionError()
            if d != RESUME:
                if not (d in index):
                    raise AssertionError()
                helper = maps['child'](t, objects, label, d)
                if not (len(helper) == 1):
                    raise AssertionError()
                if not (helper[0][-1] == (d in (0x28286e0, 0x2825260, 0x1cbef10, RECORD, SET))):
                    raise AssertionError()
        print(hex(x), k, hex(d), hex(resolved), ROLES.get(d), helper, data)
        refs.append(dict(destination=d, resolved=resolved, symbol=label, helpers=helper, data=data))
    return refs


def corruptions(a, code, raw, rels, twins, t):
    size = len(code)
    offsets = [r['offset'] for r in rels]
    spans = list(zip([0]+[x+4 for x in offsets], offsets+[size]))

    def accepts(b):
        return len(b) == size and all(b[l:h] == code[l:h] for l, h in spans) and all(
            guard['rel32'](b, a, x) == d for x, d in zip(offsets, EDGES[a], strict=True))

    if not (accepts(raw)):
        raise AssertionError()
    if not (not any(accepts(b) for b in [raw[:-1], raw+b'\0', t.read(a-1, size), t.read(a+1, size)])):
        raise AssertionError()
    for i in range(size*8):
        bad = bytearray(raw)
        bad[i//8] ^= 1 << (i%8)
        if not (not accepts(bad)):
            raise AssertionError()
    for x in offsets:
        bad = bytearray(raw)
        bad[x] ^= 1
        if not (v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)):
            raise AssertionError()
    print('rejected shifts and length +/-1, bit mutations', size*8, 'redirects', len(rels))
    for peer in twins:
        if peer['start'] == a:
            continue
        changed = []
        for x, dest, other in zip(offsets, EDGES[a], peer['slots'], strict=True):
            if dest != other:
                bad = bytearray(raw)
                struct.pack_into('<i', bad, x, other-a-x-4)
                if not (v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)):
                    raise AssertionError()
                changed.append(x)
        if not (changed == [0x3f, 0x4c, 0x8d, 0x95]):
            raise AssertionError()
        print('rejected peer', hex(peer['start']), changed)


def main(root):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA == guard['DIGEST']):
        raise AssertionError()
    print('RE-001 #3906 node #115', v.SHA)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print('Python', sys.version.split()[0], 'pyelftools', v.elftools.__version__,
          'capstone', guard['capstone'].__version__)
    hashes, builds = {}, {}
    for kind, path in [('set', root), ('record', root/'record')]:
        if not (not (path/'a').samefile(path/'b')):
            raise AssertionError()
        builds[path], hashes[kind] = load(path/'a')
        if not (load(path/'b')[1] == hashes[kind]):
            raise AssertionError()
    print('equal objects', hashes)
    negative = controls(root, builds[root], builds[root/'record'])
    child = check_set(t, builds[root])
    if not (child['comparison']['equal_non_relocation_bytes'] == 692):
        raise AssertionError()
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
    records, offsets, blob = [], {}, b''
    for a, (size, label, callers) in CASES.items():
        objects = builds[root if a in (BULK, SET) else root/'record']
        obj, fn = select(objects, a)
        name, code = fn[:2]
        frame = index[a]
        if not (len(code) == size and a+size == t.fde[a] == frame['end']):
            raise AssertionError()
        if not (base <= a and a+size <= base+len(text)):
            raise AssertionError()
        raw, rels = t.read(a, size), fields(fn)
        stats = v.compare(code, raw, rels)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        sites = guard['incoming'](text, base, a, frames)
        if not ([(s['caller'], s['site']) for s in sites] == [
            (caller, x) for caller, xs in callers.items() for x in xs]):
            raise AssertionError()
        if not (all(s['opcode'] == ('jmp' if s['site'] == 0x1c57816 else 'call') for s in sites)):
            raise AssertionError()
        print(hex(a), size, label, 'raw', stats['raw_equal_bytes'], 'calls', sites)
        tables = unwind(obj, fn, t, frame)
        if not (tables['object_cfi'] == tables['target_cfi']):
            raise AssertionError()
        if not (tables['object_lsda'] == tables['target_lsda'] and tables['object_lsda']):
            raise AssertionError()
        print('unwind', tables)
        twins = guard['twins'](text, base, code, rels, frames)
        family = list(CHILDREN) if a in CHILDREN else [a]
        if not ([(row['start'], row['slots']) for row in twins] == [(d, EDGES[d]) for d in family]):
            raise AssertionError()
        refs = references(t, objects, obj, fn, a, raw, index)
        nested = []
        if a in CHILDREN:
            tail, head = CHILDREN[a]
            for d, length, off, edge in [(tail, 270, 0x29, 0x2ccf910), (head, 203, 0xb6, 0x244be40)]:
                if not (t.fde[d] == d+length):
                    raise AssertionError()
                site = d+off
                if not (t.read(site, 1) == b'\xe8' and site+5+v.i32(t.read(site, 5), 1) == edge):
                    raise AssertionError()
                nested.append((site, edge))
                print('nested', hex(site), hex(edge))
        corruptions(a, code, raw, rels, twins, t)
        if code not in offsets:
            offsets[code] = len(blob)
            blob += code
        records.append(dict(start=a, end=a+size, frame=frame, symbol=name, callers=sites,
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=offsets[code],
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables,
            nested_calls=nested))
    if not (len(offsets) == 4 and len(blob) == 2975):
        raise AssertionError()
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, controls=negative, set_drop=child)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
