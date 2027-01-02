"""RE-001 #3906. Compare five consuming map collectors and a tagged cleanup."""
from pathlib import Path
import json
import runpy
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
ITEMS = ROOT / 'research/work-items'
maps = runpy.run_path(str(ITEMS / 'RE-001-foundation-map-json/census.py'))
guard = runpy.run_path(str(ITEMS / 'RE-001-node115-map-guards/census.py'))
v = maps['v']
prior = runpy.run_path(str(ITEMS / 'RE-001-foundation-map-promotion/census.py'))
load, fields = prior['load'], prior['fields']
WINDOW_PREFIX = 'node115-consuming-tree-'
CLEAN = 0x1c59d10
CASES = {
    CLEAN: (199, 136, 'cleanup', [(0x1d04bc0, 0x1d0580b)]),
    0x235a510: (936, 136, 'tagged-tree', [(0x2db7800, 0x2db78c6)]),
    0x2362530: (793, 176, 'unwind-pair', [(0x2dc17f0, 0x2dc189f)]),
    0x2363bf0: (917, 128, 'twap-build', [(0x2dc6610, 0x2dc66dd)]),
    0x2374730: (915, 96, 'set', [(0x2e098e0, 0x2e0bac9), (0x2e098e0, 0x2e0fb2b),
                                (0x2e098e0, 0x2e0fd3f), (0x2e20050, 0x2e2014d)]),
    0x2352840: (880, 112, 'nested', [(0x2dc83f0, 0x2dc84a1)]),
}
ERROR, MALLOC, FREE, PANIC = 0x64df498, 0x64df480, 0x64df4a0, 0x64df4c0
COPY, RESUME, RESERVE = 0x64df508, 0x63f0a50, 0x231e050
GOT = {ERROR: 0x141e264, MALLOC: 0x6355830, FREE: 0x635de30, PANIC: 0x1680cab, COPY: 'memcpy'}
ROLES = {ERROR: 'handle_error', MALLOC: 'malloc', FREE: 'sdallocx', PANIC: 'panic_in_cleanup',
         COPY: 'memcpy', RESUME: '_Unwind_Resume', RESERVE: 'do_reserve_and_handle',
         0x244cd00: 'dying_next', 0x2437be0: 'drop_in_placeNt', 0x24808e0: '4Drop4drop',
         0x2431ed0: 'drop_in_placeINtNv', 0x2313020: 'drop_in_placeINtNt'}
ROLES.update({0x2442f30: 'dying_next', 0x24716c0: '4Drop4drop', 0x2484070: '4Drop4drop',
              0x2433ef0: 'drop_in_placeINtNv', 0x22ff3a0: 'drop_in_placeINtNt'})
ROLES.update({0x244ea80: 'dying_next', 0x243a410: 'drop_in_placeNt', 0x247ef90: '4Drop4drop',
              0x2434b60: 'drop_in_placeINtNv', 0x2300d00: 'drop_in_placeINtNt'})
EDGES = {
    0x2352840: [ERROR, MALLOC, 0x244ea80, 0x244ea80, 0x243a410, 0x244ea80, RESERVE,
                0x247ef90, PANIC, 0x247ef90, PANIC, 0x2434b60, 0x2300d00, RESUME, PANIC,
                0x244ea80, 0x243a410, 0x244ea80, RESUME, PANIC, 0x2434b60, PANIC, PANIC, PANIC],
    0x2374730: [ERROR, MALLOC, 0x2442f30, 0x2442f30, 0x24716c0, 0x2442f30, RESERVE,
                0x2484070, PANIC, 0x2484070, PANIC, 0x2433ef0, 0x22ff3a0, PANIC,
                0x2442f30, 0x24716c0, 0x2442f30, RESUME, PANIC, 0x2433ef0, PANIC,
                PANIC, PANIC],
    CLEAN: [FREE]*3,
    0x2362530: [ERROR, MALLOC, COPY, 0x244cd00, 0x244cd00, 0x2437be0, 0x244cd00,
                RESERVE, 0x24808e0, PANIC, 0x24808e0, PANIC, 0x2431ed0, 0x2313020,
                PANIC, 0x244cd00, 0x2437be0, 0x244cd00, RESUME, PANIC, 0x2431ed0,
                PANIC, PANIC, PANIC],
}
for a, step, drop, vec in [(0x235a510, 0x244a820, 0x2480ab0, 0x22ff310),
                           (0x2363bf0, 0x2449d10, 0x2481e00, 0x2312c60)]:
    ROLES.update({step: 'dying_next', drop: '4Drop4drop', vec: 'drop_in_placeINtNt'})
    EDGES[a] = [ERROR, MALLOC, step, step, FREE, step, RESERVE, drop, PANIC, drop,
                PANIC, vec, RESUME, step, FREE, step, RESUME, PANIC, PANIC]


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, stride = CASES[a][:2]
        if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label='core drop_in_place tagged DedupSortedIter (0x1c59d10)' if a == CLEAN else
                  f'alloc Vec::from_iter of BTreeMap::IntoIter, {stride}-byte layout witness ({a:#x})',
            component='foundation', dependency='rust-core' if a == CLEAN else 'rust-alloc', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def select(objects, a):
    tags = ('DedupSortedIter', 'drop_in_place', '5Value') if a == CLEAN else (
        '3vec14spec_from_iter', '3map8IntoIter', {0x2362530: '6Record', 0x2352840: '4E104'}.get(a, '5Value'))
    pair, = [(obj, fn) for obj in objects for fn in obj.funcs if all(tag in fn[0] for tag in tags)]
    return pair


def unwind(obj, fn, t, frame):
    if frame['start'] != CLEAN:
        return prior['unwind'](obj, fn, t, frame)
    eh, = [i for i, sec in enumerate(obj.sections) if sec.name == '.eh_frame']
    p, = [x-8 for x, (k, sym, add) in obj.relocs[eh].items()
          if sym['st_shndx'] == fn[3] and k == 2 and add == 0]
    q, buf = frame['fde'], obj.bytes(eh)
    if not (frame['lsda'] is None and p+17 not in obj.relocs[eh]):
        raise AssertionError()
    if not (buf[p+12:p+17] == t.raw[q+12:q+17] == len(fn[1]).to_bytes(4, 'little') + bytes(1)):
        raise AssertionError()
    src, dst = buf[p+17:p+4+v.i32(buf, p)], t.raw[q+17:q+4+v.i32(t.raw, q)]
    return dict(object_cfi=src.hex(), target_cfi=dst.hex(), object_lsda='', target_lsda='')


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
        r, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == COPY]
        if not (r['r_info_type'] == 6 and r['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == 'memcpy'):
            raise AssertionError()
        print('memcpy import', hex(COPY))
    hashes, negative, records, blob = {}, {}, [], b''
    for a, (size, stride, marker, callers) in CASES.items():
        objects, hashes[marker] = load(root/'a'/marker)
        if not (load(root/'b'/marker)[1] == hashes[marker]):
            raise AssertionError()
        print(marker, 'equal objects', hashes[marker])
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
        print(hex(a), size, 'stride', stride, 'raw', stats['raw_equal_bytes'], 'calls', sites)
        tables = unwind(obj, fn, t, frame)
        if not (tables['object_cfi'] == tables['target_cfi']):
            raise AssertionError()
        if not (tables['object_lsda'] == tables['target_lsda']):
            raise AssertionError()
        if not (len(tables['object_lsda'])//2 == {CLEAN: 0, 0x2362530: 100, 0x2374730: 96, 0x2352840: 100}.get(a, 84)):
            raise AssertionError()
        print('unwind', tables)
        edges = EDGES[a]
        twins = guard['twins'](text, base, code, rels, frames)
        if not ([(r['start'], r['slots']) for r in twins] == [(a, edges)]):
            raise AssertionError()
        refs, bindings = [], {}
        for (x, k, s, add), dest in zip(reloc, edges, strict=True):
            role = ROLES[dest]
            label = s.name or obj.sections[s['st_shndx']].name
            if not (role in label and add == -4 and k == (9 if dest in GOT else 4)):
                raise AssertionError()
            if a == CLEAN:
                if not (raw[x-2:x].hex() == {63: '8b25', 145: 'ff15', 183: 'ff25'}[x]):
                    raise AssertionError()
            else:
                opcode = {FREE: '8b25', COPY: '8b1d'}.get(dest, 'ff15')
                if not (raw[x-2:x].hex() == opcode if k == 9 else raw[x-1] == 0xe8):
                    raise AssertionError()
            if not (bindings.setdefault(label, dest) == dest):
                raise AssertionError()
            resolved = 'memcpy' if dest == COPY else t.rel[dest] if k == 9 else dest
            if not (resolved == GOT.get(dest, dest)):
                raise AssertionError()
            if not (resolved in index or resolved in (RESUME, 'memcpy')):
                raise AssertionError()
            helpers = maps['child'](t, objects, label, resolved) if resolved in index else []
            if dest not in GOT and dest != RESUME:
                if not (len(helpers) == 1):
                    raise AssertionError()
                if not (helpers[0][-1] == (dest not in (RESERVE, 0x2437be0, 0x24808e0, 0x2313020,
                                                         0x2442f30, 0x24716c0, 0x2300d00))):
                    raise AssertionError()
            refs.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helpers))
            print(hex(x), k, hex(dest), resolved, role, helpers)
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
        controls, digests = load(root/'control'/marker)
        _, alt = select(controls, a)
        diff = [i for i, (x, y) in enumerate(zip(code, alt[1])) if x != y]
        if not (len(alt[1]) == {0x2362530: 633, 0x2352840: 784}.get(a, size)):
            raise AssertionError()
        if a in (0x235a510, 0x2363bf0, 0x2374730):
            if not (not diff and fields(alt) == rels):
                raise AssertionError()
        elif a == CLEAN:
            if not (diff == [0x98] and code[0x98] == 1 and alt[1][0x98] == 2):
                raise AssertionError()
        print(marker, 'control', len(alt[1]), 'first differences', diff[:6])
        negative[marker] = dict(objects=digests, body=alt[1].hex(), relocations=fields(alt))
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, control=negative)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
