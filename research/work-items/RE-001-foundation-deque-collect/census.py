"""RE-001 #3906. Compare seven deque collection extents and disambiguate a cleanup layout."""
from pathlib import Path
import json
import runpy
import struct
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
ITEMS = ROOT / 'research/work-items'
maps = runpy.run_path(str(ITEMS / 'RE-001-foundation-map-json/census.py'))
guard = runpy.run_path(str(ITEMS / 'RE-001-node115-map-guards/census.py'))
v = maps['v']
WINDOW_PREFIX = 'node115-deque-collect-'
# Size, stride, deque or slice drop, vector drop, sole caller, nested cleanup call.
CASES = {
    0x234e000: (1172, 96, 0x25006c0, 0x23039b0, 0x23b5020, 0x24a9b70),
    0x2353f10: (1233, 112, 0x24fd330, 0x23073b0, 0x23a6010, 0x24b0330),
    0x2359970: (1172, 96, 0x24ff0b0, 0x2303d40, 0x239f4d0, 0x24aa210),
    0x236c270: (1169, 248, 0x24acd80, 0x2303840, 0x23a0af0, 0x2448aa0),
    0x23718d0: (1231, 104, 0x24fb630, 0x2300520, 0x23ab0b0, 0x24b45f0),
    0x23762f0: (987, 208, 0x24fe6e0, 0x2314a60, 0x23b8800, 0x24b51a0),
    0x237cd20: (999, 168, 0x2501550, 0x22f9590, 0x23b8640, 0x24b5e20),
}
FREE, COPY = 0x64df4a0, 0x64df508
GOT = {0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4c0: 0x1680cab,
       FREE: 0x635de30, COPY: 'memcpy'}
PANIC, RESUME = 0x64df4c0, 0x63f0a50


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, stride = CASES[a][:2]
        assert row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc Vec::from_iter of VecDeque::IntoIter, {stride}-byte layout witness ({a:#x})',
            component='foundation', dependency='rust-alloc', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def load(path):
    paths = sorted(path.glob('p.p.*.rcgu.o'))
    assert paths
    return [v.state.Obj(p) for p in paths], {p.name: v.sha(p.read_bytes()) for p in paths}


def select(objects):
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if '3vec14spec_from_iter' in f[0]
                  and '12SpecFromIter' in f[0] and 'vec_deque9into_iter8IntoIter' in f[0]]
    return obj, fn


def unwind(obj, fn, t, frame):
    name, code, _, section, offset = fn
    assert offset == 0 and code == obj.bytes(section)
    eh, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    refs = obj.relocs[eh]
    p, = [x-8 for x, (k, sym, add) in refs.items()
          if sym['st_shndx'] == section and k == 2 and add == 0]
    k, sym, add = refs[p+17]
    j = sym['st_shndx']
    assert (k, add, obj.sections[j].name) == (2, 0, '.gcc_except_table.' + name)
    assert not obj.relocs.get(j)
    b, table = obj.bytes(eh), obj.bytes(j)
    q = frame['fde']
    assert b[p+12:p+17] == t.raw[q+12:q+17]
    src = b[p+21:p+4+v.i32(b, p)]
    dst = t.raw[q+21:q+4+v.i32(t.raw, q)]
    assert src == dst
    return dict(object_cfi=src.hex(), target_cfi=dst.hex(), object_lsda=table.hex(),
                target_lsda=t.read(frame['lsda'], len(table)).hex())


def fields(fn):
    return [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fn[2]]


def main(root):
    assert __debug__ and not (root/'a').samefile(root/'b')
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA == guard['DIGEST']
    print('RE-001 #3906 node #115', v.SHA, flush=True)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip(), flush=True)
    print('Python', sys.version.split()[0], 'pyelftools', v.elftools.__version__,
          'capstone', guard['capstone'].__version__, flush=True)
    hashes, offsets = {}, {}
    frames = v.eh_frame_records(t.raw)[1]
    index = {f['start']: f for f in frames}
    with Path('artifacts/node/115/hl-node').open('rb') as file:
        elf = v.ELFFile(file)
        sec = elf.get_section_by_name('.text')
        text, base = sec.data(), sec['sh_addr']
        slot = RESUME+6+v.i32(t.read(RESUME, 6), 2)
        r, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == slot]
        assert r['r_info_type'] == 7 and r['r_addend'] == 0
        assert elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume'
        print('unwind import', hex(slot), flush=True)
        r, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == COPY]
        assert r['r_info_type'] == 6 and r['r_addend'] == 0
        assert elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == 'memcpy'
        print('memcpy import', hex(COPY), flush=True)
    records, blob = [], b''
    for a, (size, stride, drop, vec, caller, elem) in CASES.items():
        tag = format(a, 'x')
        objects, hashes[tag] = load(root/'a'/tag)
        assert len(objects) == 3 and load(root/'b'/tag)[1] == hashes[tag]
        print('equal objects', tag, hashes[tag], flush=True)
        bindings = {}
        callers = [(caller, caller+44)]
        obj, fn = select(objects)
        name, code, reloc, _, _ = fn
        frame = index[a]
        assert len(code) == size and a+size == t.fde[a] == frame['end']
        raw, rels = t.read(a, size), fields(fn)
        stats = v.compare(code, raw, rels)
        assert stats['relocation_qualified']
        sites = guard['incoming'](text, base, a, frames)
        assert [(s['caller'], s['site']) for s in sites] == callers
        assert all(s['opcode'] == 'call' for s in sites)
        print(hex(a), size, 'stride', stride, 'raw', stats['raw_equal_bytes'], 'calls', sites, flush=True)
        tables = unwind(obj, fn, t, frame)
        assert tables['object_lsda'] == tables['target_lsda'] and len(tables['object_lsda']) == ({248: 136, 168: 88, 208: 88}.get(stride, 80))
        print('unwind', tables, flush=True)
        copies = 3 if stride > 128 else 0
        edges = [0x64df498, 0x64df480] + [COPY]*copies + [
            drop, FREE, FREE, vec, PANIC, drop, RESUME, FREE, RESUME, PANIC, FREE, PANIC]
        roles = ['handle_error', 'malloc'] + ['memcpy']*copies + [
            '4Drop4drop', 'sdallocx', 'sdallocx', 'drop_in_place', 'panic_in_cleanup',
            '4Drop4drop', '_Unwind_Resume', 'sdallocx', '_Unwind_Resume', 'panic_in_cleanup',
            'sdallocx', 'panic_in_cleanup']
        if stride == 248:
            # VecDeque::drop is inlined. Six calls drop the two slices and handle unwind.
            edges[5:] = [drop, drop, FREE, drop, FREE, vec, PANIC, PANIC, drop, drop,
                         RESUME, FREE, RESUME, drop, PANIC, FREE, PANIC, PANIC]
            roles[5:] = ['drop_in_placeS', 'drop_in_placeS', 'sdallocx', 'drop_in_placeS',
                         'sdallocx', 'drop_in_placeI', 'panic_in_cleanup', 'panic_in_cleanup',
                         'drop_in_placeS', 'drop_in_placeS', '_Unwind_Resume', 'sdallocx',
                         '_Unwind_Resume', 'drop_in_placeS', 'panic_in_cleanup', 'sdallocx',
                         'panic_in_cleanup', 'panic_in_cleanup']
        # The two 96-byte cases reach different destructors even one level deeper.
        site = drop + {96: 0x7f, 104: 0x6d, 112: 0x6d, 168: 0x70, 208: 0x70, 248: 0xe6}[stride]
        assert site+5 <= t.fde[drop] and t.read(site, 1) == bytes([0xe8])
        assert site+5+v.i32(t.read(site, 5), 1) == elem and elem in index
        print('nested cleanup', hex(site), hex(elem), flush=True)
        twins = guard['twins'](text, base, code, rels, frames)
        assert [twin['start'] for twin in twins if twin['slots'] == edges] == [a]
        assert len(twins) == {96: 5, 112: 3}.get(stride, 1)
        print('layout peers', [hex(twin['start']) for twin in twins], flush=True)
        refs = []
        for (x, k, s, add), dest, role in zip(reloc, edges, roles, strict=True):
            label = s.name or obj.sections[s['st_shndx']].name
            assert role in label and add == -4 and k == (9 if dest in GOT else 4)
            if dest == COPY and stride == 248 and x in (0xfd, 0x230):
                assert raw[x-3:x] == bytes.fromhex('4c8b2d' if x == 0xfd else '488b1d')
            elif dest == COPY and x == 0x113:
                assert raw[x-3:x] == bytes.fromhex('4c8b25')  # mov r12, [rip+disp32]
            elif dest == COPY and x in (0x230, 0x240):
                assert raw[x-3:x] == bytes.fromhex('4c8b3d')  # mov r15, [rip+disp32]
            else:
                assert raw[x-2:x] == b'\xff\x15' if k == 9 else raw[x-1] == 0xe8
            assert bindings.setdefault(label, dest) == dest
            resolved = 'memcpy' if dest == COPY else t.rel[dest] if k == 9 else dest
            assert resolved == GOT.get(dest, dest)
            assert resolved in index or resolved in (RESUME, 'memcpy')
            helpers = maps['child'](t, objects, label, resolved) if resolved in index else []
            if dest not in GOT and dest != RESUME:
                assert len(helpers) == 1
                assert helpers[0][-1] == (dest not in (0x2300520, 0x24acd80))
            refs.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helpers))
            print(hex(x), k, hex(dest), hex(resolved) if isinstance(resolved, int) else resolved, role, helpers, flush=True)
        spans = list(zip([0]+[x+4 for x, *_ in reloc], [x for x, *_ in reloc]+[size]))

        def accepts(b):
            return len(b) == size and all(b[l:h] == code[l:h] for l, h in spans) and all(
                guard['rel32'](b, a, x) == d for (x, *_), d in zip(reloc, edges, strict=True))

        assert accepts(raw)
        assert not any(accepts(b) for b in [raw[:-1], raw+b'\0', t.read(a-1, size), t.read(a+1, size)])
        for i in range(size*8):
            bad = bytearray(raw)
            bad[i//8] ^= 1 << (i%8)
            assert not accepts(bad)
        for x, *_ in reloc:
            bad = bytearray(raw)
            bad[x] ^= 1
            assert v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)
        for twin in twins:
            if twin['start'] == a:
                continue
            for (x, *_), dest, other in zip(reloc, edges, twin['slots'], strict=True):
                if dest != other:
                    bad = bytearray(raw)
                    struct.pack_into('<i', bad, x, other - a - x - 4)
                    assert v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)
                    print('rejected peer', hex(x), hex(other), flush=True)
        print('rejected shifts and length +/-1, bit mutations', size*8, 'redirects', len(rels), flush=True)
        records.append(dict(start=a, end=a+size, frame=frame, symbol=name, callers=sites,
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=offsets.setdefault(code, len(blob)),
            nested_cleanup_call=dict(site=site, destination=elem),
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables))
        if offsets[code] == len(blob):
            blob += code
    assert len(offsets) == 6 and len(blob) == 6791
    assert records[0]['source_offset'] == records[2]['source_offset']
    control, _ = load(root/'control'/'2353f10')
    obj, fn = select(control)
    a = 0x2353f10
    assert v.compare(fn[1], t.read(a, 1233), fields(fn))['relocation_qualified']
    negative = unwind(obj, fn, t, index[a])
    assert v.sha(fn[1]) == records[1]['source_body_sha256']
    assert negative['object_lsda'] == negative['target_lsda']
    for i, dest in [(2, 0x24fd330), (5, 0x23073b0)]:
        sym = fn[2][i][2]
        label = sym.name or obj.sections[sym['st_shndx']].name
        alternate = maps['child'](t, control, label, dest)
        assert alternate and not any(h[-1] for h in alternate)
        negative[hex(dest)] = alternate
    print('rejected split tuple despite matching text and LSDA', v.sha(fn[1]), negative, flush=True)
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, control=negative)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b), flush=True)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
