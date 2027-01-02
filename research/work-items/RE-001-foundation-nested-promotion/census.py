"""RE-001 #3906. Compare VecDeque to BTreeMap promotions of nested 112-byte rows."""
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
wide = runpy.run_path(str(PACKET.parent / 'RE-001-foundation-wide-promotion/census.py'))
select = wide['select']
WINDOW_PREFIX = 'node115-nested-promotion-'
CASES = {0x23afcc0: (408, 'E104', [(0x2dc83f0, 0x2dc855b)])}
MALLOC, FREE, ERROR, RESUME = 0x64df480, 0x64df4a0, 0x64df490, 0x63f0a50
GOT = {MALLOC: 0x6355830, FREE: 0x635de30, ERROR: 0x141e251, 0x64e56a8: 0x4f37a10}
EDGES = {0x23afcc0: [0x23650a0, MALLOC, 0x1ceaf20, 0x2327d60, FREE, 0x26d0080,
                     ERROR, 0x64e56a8, 0x242d220, RESUME]}
ROLES = ['SpecFromIter', 'malloc', 'bulk_push', '4Drop4drop', 'sdallocx',
         'insertion_sort_shift_left', 'handle_alloc_error', 'driftsort_main',
         'drop_in_placeINtNt', '_Unwind_Resume']


def check_child(t, index, objects, dest, label):
    results = maps['child'](t, objects, label, dest)
    (_, n, size, ok), = results
    if not ok:
        if not ((dest, n, size) in [(0x23650a0, 1167, 1227), (0x1ceaf20, 3032, 3323)]):
            raise AssertionError()
        return dict(comparison=results)
    expected = {0x2327d60: [(47, 9, FREE)], 0x26d0080: [],
                0x242d220: [(5, 4, 0x2327d60), (30, 9, FREE)]}
    obj, fn = next((o, f) for o in objects for f in o.funcs if f[0] == label.removeprefix('.text.'))
    raw = t.read(dest, n)
    calls = []
    for x, k, s, add in fn[2]:
        addr = guard['rel32'](raw, dest, x)
        if not (add == -4 and (s.name == 'sdallocx' if addr == FREE else '4Drop4drop' in s.name)):
            raise AssertionError()
        calls.append((x, k, addr))
    if not (calls == expected[dest]):
        raise AssertionError()
    frame = index[dest]
    eh, = [i for i, sec in enumerate(obj.sections) if sec.name == '.eh_frame']
    p, = [x-8 for x, (k, sym, add) in obj.relocs[eh].items()
          if sym['st_shndx'] == fn[3] and k == 2 and add == 0]
    q, buf = frame['fde'], obj.bytes(eh)
    if not (frame['lsda'] is None and p+17 not in obj.relocs[eh]):
        raise AssertionError()
    if not (buf[p+12:p+17] == t.raw[q+12:q+17] == n.to_bytes(4, 'little') + bytes(1)):
        raise AssertionError()
    src, dst = buf[p+17:p+4+v.i32(buf, p)], t.raw[q+17:q+4+v.i32(t.raw, q)]
    if not (src == dst or src == dst+bytes(4) or dst == src+bytes(4)):
        raise AssertionError()
    return dict(comparison=results, body=fn[1].hex(), relocations=fields(fn),
                calls=calls, object_cfi=src.hex(), target_cfi=dst.hex(),
                stats=v.compare(fn[1], raw, fields(fn)))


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
                    helper = check_child(t, index, objects, dest, label)
            refs.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helper))
            print(hex(x), k, hex(dest), hex(resolved), role, helper and helper['comparison'])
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
            for mode, length in [('control', 472), ('default', 398)]:
                controls, digests = load(root/mode)
                _, ctl = select(controls, method)
                if not (len(ctl[1]) == length):
                    raise AssertionError()
                first = next(i for i, (x, y) in enumerate(zip(code, ctl[1])) if x != y)
                if not (first == 84):
                    raise AssertionError()
                negative[mode] = dict(length=length, first_difference=first, objects=digests,
                                      body=ctl[1].hex(), relocations=fields(ctl))
                print(mode, length, 'first difference', hex(first))
        if not (code == blob[offsets[name]:offsets[name]+size]):
            raise AssertionError()
        records.append(dict(start=a, end=a+size, frame=frame, symbol=name, callers=sites,
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=offsets[name],
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables))
    if not (len(offsets) == 1 and len(blob) == 408):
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
