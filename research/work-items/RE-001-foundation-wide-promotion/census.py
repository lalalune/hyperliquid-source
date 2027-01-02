"""RE-001 #3906. Compare VecDeque to BTreeMap promotions of 120- and 224-byte rows."""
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
WINDOW_PREFIX = 'node115-wide-promotion-'
CASES = {
    0x23a1720: (398, 'Value', [(0x2dc7690, 0x2dc77e6)]),
    0x23a6b40: (402, 'Annotation', [(0x2db8650, 0x2db8784)]),
    0x23ad0f0: (398, 'Value', [(0x2dc7250, 0x2dc73a6)]),
}
MALLOC, FREE, ERROR, RESUME = 0x64df480, 0x64df4a0, 0x64df490, 0x63f0a50
GOT = {MALLOC: 0x6355830, FREE: 0x635de30, ERROR: 0x141e251,
       0x64e5230: 0x4f43c30, 0x64e53d8: 0x4f3a2e0, 0x64e55d0: 0x4f3ea50}
EDGES = {
    0x23a1720: [0x23740b0, MALLOC, 0x1ce1710, FREE, 0x26c8a00, ERROR, 0x64e5230, 0x242d820, RESUME],
    0x23a6b40: [0x235d330, MALLOC, 0x1d03e90, FREE, 0x26d2c80, ERROR, 0x64e53d8, 0x2428850, RESUME],
    0x23ad0f0: [0x2359320, MALLOC, 0x1d2bcd0, FREE, 0x26c8a00, ERROR, 0x64e55d0, 0x242d820, RESUME],
}
ROLES = ['SpecFromIter', 'malloc', 'bulk_push', 'sdallocx', 'insertion_sort_shift_left',
         'handle_alloc_error', 'driftsort_main', 'drop_in_placeINtNt', '_Unwind_Resume']


def select(objects, model):
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if f[0].startswith('_RINvXs') and '5btree3map' in f[0]
                  and '9from_iterINt' in f[0] and '9vec_deque9into_iter' in f[0]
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
            label=f'alloc BTreeMap::from_iter from VecDeque, {label} layout ({a:#x})',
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
    controls, _ = load(root/'control')
    negative, offsets, records, blob = {}, {}, [], b''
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
        if not ({r['start']: r['slots'] for r in twins} == {
            b: EDGES[b] for b, (_, m, _) in CASES.items() if m == method}):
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
                    if not (helper[0][-1] == (role == 'insertion_sort_shift_left')):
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
        if name not in offsets:
            offsets[name] = len(blob)
            blob += code
            _, ctl = select(controls, method)
            if not (ctl[0] == name and len(ctl[1]) == size + 25):
                raise AssertionError()
            start = size - 23
            if not (code[:start] == ctl[1][:start] and code[start] != ctl[1][start]):
                raise AssertionError()
            negative[method] = dict(length=len(ctl[1]), first_difference=start, body=ctl[1].hex(),
                                    relocations=fields(ctl))
            print('default inlining', method, len(ctl[1]), 'first difference', hex(start))
        if not (code == blob[offsets[name]:offsets[name]+size]):
            raise AssertionError()
        records.append(dict(start=a, end=a+size, frame=frame, symbol=name, callers=sites,
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=offsets[name],
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables))
    if not (len(offsets) == 2 and len(blob) == 800):
        raise AssertionError()
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, control=negative)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
