"""RE-001 #3906. Compare Vec to BTreeMap collection for two order layouts."""
from pathlib import Path
import json
import runpy
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
prior = runpy.run_path(str(PACKET.parent / 'RE-001-foundation-map-promotion/census.py'))
v, guard, maps = prior['v'], prior['guard'], prior['maps']
fields, load, unwind = prior['fields'], prior['load'], prior['unwind']
WINDOW_PREFIX = 'node115-order-vector-'
CASES = {
    0x23a26f0: (376, 'Value', [(0x2cfd920, 0x2cfd9c7), (0x2d9de90, 0x2d9dfc3)]),
    0x23ac770: (376, 'Spot', [(0x2cfcad0, 0x2cfcb77), (0x2d9e0c0, 0x2d9e1f3)]),
}
MALLOC, FREE, ERROR, RESUME = 0x64df480, 0x64df4a0, 0x64df490, 0x63f0a50
GOT = {MALLOC: 0x6355830, FREE: 0x635de30, ERROR: 0x141e251,
       0x64e5280: 0x36ec220, 0x64e55a0: 0x36eefe0}
EDGES = {
    0x23a26f0: [0x22ce0d0, MALLOC, 0x1ce1710, FREE, 0x26c8a00, ERROR, 0x64e5280, 0x242d820, RESUME],
    0x23ac770: [0x22ce530, MALLOC, 0x1d2bcd0, FREE, 0x26c8a00, ERROR, 0x64e55a0, 0x242d820, RESUME],
}
ROLES = ['SpecFromIter', 'malloc', 'bulk_push', 'sdallocx', 'insertion_sort_shift_left',
         'handle_alloc_error', 'driftsort_main', 'drop_in_placeINtNt', '_Unwind_Resume']


def select(objects, model):
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if f[0].startswith('_RINvXs') and '5btree3map' in f[0]
                  and '9from_iterINt' in f[0] and '3vec9into_iter' in f[0]
                  and '8BTreeMapy' in f[0] and model in f[0]]
    return obj, fn


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc BTreeMap::from_iter from Vec::IntoIter, {label} layout ({a:#x})',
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
    controls, control_hashes = load(root/'control')
    negative, records, blob = {}, [], b''
    for a, (size, method, callers) in CASES.items():
        obj, fn = select(objects, method)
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
        if not (tables['object_lsda'] == tables['target_lsda'] and len(tables['object_lsda']) == 56):
            raise AssertionError()
        if not (tables['object_cfi'] == tables['target_cfi']):
            raise AssertionError()
        print('unwind', tables)
        edges = EDGES[a]
        twins = guard['twins'](text, base, code, rels, frames)
        if not ({r['start']: r['slots'] for r in twins} == EDGES):
            raise AssertionError()
        refs = []
        for (x, k, s, add), dest, role in zip(reloc, edges, ROLES, strict=True):
            label = s.name or obj.sections[s['st_shndx']].name
            if not (add == -4 and role in label):
                raise AssertionError()
            helper, resolved = [], dest
            if dest in GOT:
                if not (k == 9 and raw[x-2:x] == bytes.fromhex('ff15')):
                    raise AssertionError()
                resolved = t.rel[dest]
                if not (resolved == GOT[dest] and resolved in index):
                    raise AssertionError()
            else:
                if not (k == 4 and raw[x-1] == 0xe8):
                    raise AssertionError()
                if dest != RESUME:
                    if not (dest in index):
                        raise AssertionError()
                    helper = maps['child'](t, objects, label, dest)
                    if not (len(helper) == 1):
                        raise AssertionError()
                    if not (helper[0][-1] == (role in ('SpecFromIter', 'insertion_sort_shift_left'))):
                        raise AssertionError()
            if role in ('SpecFromIter', 'bulk_push', 'driftsort_main'):
                if not (method in label):
                    raise AssertionError()
            refs.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helper))
            print(hex(x), k, hex(dest), hex(resolved), role, helper)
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
        # Both instantiated functions have identical bytes before relocation.
        # Check the three distinct destinations even when exchanging whole roles.
        other, = [b for b in CASES if b != a]
        peer = t.read(other, size)
        if not (v.compare(code, peer, rels)['relocation_qualified']):
            raise AssertionError()
        changed = [x for (x, *_), d in zip(reloc, edges, strict=True)
                   if guard['rel32'](peer, other, x) != d]
        if not (changed == [23, 207, 344]):
            raise AssertionError()
        print('peer destinations differ at', changed)
        if not blob:
            blob = code
        if not (code == blob):
            raise AssertionError()
        _, ctl = select(controls, method)
        if not (ctl[0] == name and len(ctl[1]) == 401):
            raise AssertionError()
        start = 353
        if not (code[:start] == ctl[1][:start] and code[start] != ctl[1][start]):
            raise AssertionError()
        negative[method] = dict(length=len(ctl[1]), first_difference=start, body=ctl[1].hex(),
                                relocations=fields(ctl))
        print('default inlining', method, len(ctl[1]), 'first difference', hex(start))
        records.append(dict(start=a, end=a+size, frame=frame, symbol=name, callers=sites,
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=0,
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables,
            peer_destination_differences=changed))
    left, right = records
    if not (left['symbol'] != right['symbol'] and left['target_body_sha256'] != right['target_body_sha256']):
        raise AssertionError()
    if not (len(blob) == 376 and left['relocations'] == right['relocations']):
        raise AssertionError()
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, control=negative,
                  control_objects=control_hashes)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
