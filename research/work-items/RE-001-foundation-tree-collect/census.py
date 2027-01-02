"""RE-001 #3906. Compare three Vec collections and disambiguate a cleanup layout."""
from pathlib import Path
import json
import runpy
import struct
import subprocess
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
ITEMS = ROOT / 'research/work-items'
maps = runpy.run_path(str(ITEMS / 'RE-001-foundation-map-json/census.py'))
guard = runpy.run_path(str(ITEMS / 'RE-001-node115-map-guards/census.py'))
v = maps['v']
WINDOW_PREFIX = 'node115-tree-collect-'
# Extent, row, type marker, dying_next, iterator drop, vector drop, callers.
CASES = {
    0x2375bf0: (657, 112, '5L1Map', 0x244df70, 0x24822a0, 0x23073b0,
                [(0x2db6ba0, 0x2db6c61)]),
    0x237e140: (617, 88, '4Four', 0x244c1f0, 0x2483990, 0x2301250,
                [(0x2cf8f20, 0x2cf928b)]),
    0x23805e0: (656, 96, '3Two', 0x2442070, 0x2480960, 0x2307ca0,
                [(0x2db48c0, 0x2db4975), (0x2dd0650, 0x2dd085a), (0x2dd0650, 0x2dd096d)]),
}
GOT = {0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4c0: 0x1680cab}
PANIC, RESUME = 0x64df4c0, 0x63f0a50


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, stride = CASES[a][:2]
        assert row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc Vec::from_iter of BTreeMap::IntoIter, {stride}-byte layout witness ({a:#x})',
            component='foundation', dependency='rust-alloc', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def load(path):
    paths = sorted(path.glob('tree.tree.*.rcgu.o'))
    assert paths
    return [v.state.Obj(p) for p in paths], {p.name: v.sha(p.read_bytes()) for p in paths}


def select(objects, marker):
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if 'spec_from_iter_nested' in f[0]
                  and marker in f[0] and '8IntoIter' in f[0]]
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
    # Extra DW_CFA_nop alignment bytes only.
    assert src == dst or src == dst + bytes(4) or dst == src + bytes(4)
    return dict(object_cfi=src.hex(), target_cfi=dst.hex(), object_lsda=table.hex(),
                target_lsda=t.read(frame['lsda'], len(table)).hex())


def fields(fn):
    return [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fn[2]]


def main(root):
    assert __debug__ and not (root/'a').samefile(root/'b')
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA == guard['DIGEST']
    print('RE-001 #3906 node #115', v.SHA)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print('Python', sys.version.split()[0], 'pyelftools', v.elftools.__version__,
          'capstone', guard['capstone'].__version__)
    objects, hashes = load(root/'a')
    assert load(root/'b')[1] == hashes
    print('equal objects', hashes)
    control, _ = load(root/'control')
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
        print('unwind import', hex(slot))
    bindings, records, blob = {}, [], b''
    for a, (size, stride, marker, step, drop, vec, callers) in CASES.items():
        obj, fn = select(objects, marker)
        name, code, reloc, _, _ = fn
        frame = index[a]
        assert len(code) == size and a+size == t.fde[a] == frame['end']
        raw, rels = t.read(a, size), fields(fn)
        stats = v.compare(code, raw, rels)
        assert stats['relocation_qualified']
        sites = guard['incoming'](text, base, a, frames)
        assert [(s['caller'], s['site']) for s in sites] == callers
        assert _strict_all(s['opcode'] == 'call' for s in sites)
        print(hex(a), size, 'stride', stride, 'raw', stats['raw_equal_bytes'], 'calls', sites)
        tables = unwind(obj, fn, t, frame)
        assert tables['object_lsda'] == tables['target_lsda'] and len(tables['object_lsda']) == 120
        print('unwind', tables)
        edges = [0x64df498, 0x64df480, step, drop, 0x231e050, drop, PANIC, drop, vec,
                 PANIC, drop, RESUME, PANIC]
        roles = ['handle_error', '_rjem_malloc', 'dying_next', '4Drop4drop', 'do_reserve_and_handle',
                 '4Drop4drop', 'panic_in_cleanup', '4Drop4drop', 'drop_in_place',
                 'panic_in_cleanup', '4Drop4drop', '_Unwind_Resume', 'panic_in_cleanup']
        twins = guard['twins'](text, base, code, rels, frames)
        assert [twin['start'] for twin in twins if twin['slots'] == edges] == [a]
        assert len(twins) == (3 if a == 0x237e140 else 1)
        print('layout peers', [hex(twin['start']) for twin in twins])
        refs = []
        for (x, k, s, add), dest, role in zip(reloc, edges, roles, strict=True):
            label = s.name or obj.sections[s['st_shndx']].name
            assert role in label and add == -4 and k == (9 if dest in GOT else 4)
            assert raw[x-2:x] == b'\xff\x15' if k == 9 else raw[x-1] == 0xe8
            assert bindings.setdefault(label, dest) == dest
            resolved = t.rel[dest] if k == 9 else dest
            assert resolved == GOT.get(dest, dest)
            assert resolved in index or resolved == RESUME
            helpers = maps['child'](t, objects, label, resolved) if resolved in index else []
            if dest not in GOT and dest != RESUME:
                assert len(helpers) == 1
                assert helpers[0][-1] == (dest in (0x231e050, 0x23073b0, 0x2483990))
            refs.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helpers))
            print(hex(x), k, hex(dest), hex(resolved), role, helpers)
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
                    print('rejected peer', hex(x), hex(other))
        print('rejected shifts and length +/-1, bit mutations', size*8, 'redirects', len(rels))
        records.append(dict(start=a, end=a+size, frame=frame, symbol=name, callers=sites,
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=len(blob),
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables))
        blob += code
    obj, fn = select(control, '4Four')
    a = 0x237e140
    assert v.compare(fn[1], t.read(a, 617), fields(fn))['relocation_qualified']
    negative = unwind(obj, fn, t, index[a])
    assert v.sha(fn[1]) == records[1]['source_body_sha256']
    assert negative['object_lsda'] != negative['target_lsda']
    _, _, sym, _ = fn[2][3]
    alternate = maps['child'](t, control, sym.name, 0x2483990)
    assert alternate and not any(h[-1] for h in alternate)
    negative['iterator_drop'] = alternate
    print('rejected vector control despite matching text', v.sha(fn[1]), negative)
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, control=negative)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
