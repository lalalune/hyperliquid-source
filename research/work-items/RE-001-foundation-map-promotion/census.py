"""RE-001 #3906. Compare a BTreeMap promotion and its bulk_push layout controls."""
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
WINDOW_PREFIX = 'node115-map-promotion-'
NEXT = 0x266c860
BULK, PROMOTE = 0x1d128e0, 0x23a6010
CASES = {
    NEXT: (690, 'DedupSortedIter::next', [(BULK, 0x1d12ac8)]),
    BULK: (2651, 'NodeRef::bulk_push', [(PROMOTE, 0x23a60fb)]),
    PROMOTE: (427, 'BTreeMap::from_iter from VecDeque', [(0x2db6ba0, 0x2db6d50)]),
}
MALLOC, FREE, ERROR, PANIC = 0x64df480, 0x64df4a0, 0x64df490, 0x64df4c0
COPY, MOVE, RESUME = 0x64df508, 0x64df568, 0x63f0a50
GOT = {MALLOC: 0x6355830, FREE: 0x635de30, ERROR: 0x141e251, PANIC: 0x1680cab,
       0x64df730: 0x1680e60, 0x64df830: 0x1680c10, 0x64e53a0: 0x4f40d50}
IMPORTS = {COPY: 'memcpy', MOVE: 'memmove'}
STRINGS = {0x5cd6a8: b'assertion failed: len > 0', 0x4585c0: b'assertion failed: idx < CAPACITY',
           0x5cd888: b'assertion failed: old_left_len >= count'}
LOCATIONS = {0x641fa70: (367, 9), 0x641fae8: (698, 9), 0x641fbd8: (1538, 13), 0x641fb00: (240, 77)}
EDGES = {
    NEXT: [0x26ac160],
    BULK: [COPY, MALLOC, 0x266c860, 0x2826370, 0x1c56360, MOVE, MOVE, COPY, COPY, MOVE, COPY,
           ERROR, 0x5cd6a8, 0x641fa70, 0x64df730, ERROR, 0x4585c0, 0x641fae8, 0x64df730,
           0x5cd888, 0x641fbd8, 0x64df730, ERROR, 0x641fb00, 0x64df830, 0x1c56360, PANIC,
           FREE, 0x1c56360, PANIC, 0x1c56360, 0x1c5d1b0, RESUME, PANIC],
    PROMOTE: [0x2353f10, MALLOC, BULK, FREE, 0x26d0610, ERROR, 0x64e53a0, 0x2433960, PANIC,
              0x2433960, RESUME, PANIC],
}
ROLES = {0x26ac160: '4Drop4drop', **IMPORTS, MALLOC: 'malloc', FREE: 'sdallocx', ERROR: 'handle_alloc_error',
         PANIC: 'panic_in_cleanup', 0x64df730: '5panic', 0x64df830: 'unwrap_failed',
         0x64e53a0: 'driftsort_main', RESUME: '_Unwind_Resume', 0x266c860: 'DedupSortedIter',
         0x2826370: '4Drop4drop', 0x1c56360: 'drop_in_placeT', 0x1c5d1b0: 'DedupSortedIter',
         0x2353f10: 'SpecFromIter', BULK: 'bulk_push', 0x26d0610: 'insertion_sort_shift_left',
         0x2433960: 'drop_in_placeI'}


def check_data(t, obj, sym, dest):
    j, off, _ = obj.referent(sym, 0)
    data = obj.bytes(j)
    assert off == 0 and t.read(dest, len(data)) == data
    if dest in STRINGS:
        assert data == STRINGS[dest] and not obj.relocs.get(j)
        return data.decode()
    assert data == struct.pack('<QQII', 0, 91, *LOCATIONS[dest])
    (pos, (kind, ref, add)), = obj.relocs[j].items()
    assert (pos, kind, add) == (0, 1, 0)
    start = ref['st_value']
    path = obj.bytes(ref['st_shndx'])[start:start+91]
    assert path == t.read(t.rel[dest], 91)
    assert path == b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/node.rs'
    return dict(filename=path.decode(), pointer=t.rel[dest], line_column=LOCATIONS[dest])


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        assert row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc {label}, nested map pair model ({a:#x})',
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


def select(objects, a, key='TAhj20_yyET', value='Ayjb_EB'):
    if a == NEXT:
        (obj, fn), = [(o, f) for o in objects for f in o.funcs
                      if 'DedupSortedIter' in f[0] and '4Pair' in f[0] and '4next' in f[0]]
        return obj, fn
    method = '9bulk_push' if a == BULK else '9from_iter'
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if '5btree' in f[0] and
                  method in f[0] and key in f[0] and value in f[0] and len(f[1]) == CASES[a][0]]
    return obj, fn


def unwind(obj, fn, t, frame):
    name, code, _, section, offset = fn
    assert offset == 0 and code == obj.bytes(section)
    eh, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    refs = obj.relocs[eh]
    p, = [x-8 for x, (k, sym, add) in refs.items()
          if sym['st_shndx'] == section and k == 2 and add == 0]
    if frame['start'] == NEXT:
        assert p+17 not in refs and frame['lsda'] is None
        b, q = obj.bytes(eh), frame['fde']
        cfi = b[p+17:p+4+v.i32(b, p)]
        assert b[p+12:p+17] == t.raw[q+12:q+17] == struct.pack('<IB', len(code), 0)
        assert cfi == t.raw[q+17:q+4+v.i32(t.raw, q)]
        return dict(object_cfi=cfi.hex(), target_cfi=cfi.hex(), object_lsda='', target_lsda='')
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
        for slot, symbol in IMPORTS.items():
            r, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == slot]
            assert r['r_info_type'] == 6 and r['r_addend'] == 0
            assert elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == symbol
            print('import', hex(slot), symbol)
    bindings, records, blob = {}, [], b''
    for a, (size, method, callers) in CASES.items():
        obj, fn = select(objects, a)
        name, code, reloc, _, _ = fn
        frame = index[a]
        assert len(code) == size and a+size == t.fde[a] == frame['end']
        raw, rels = t.read(a, size), fields(fn)
        stats = v.compare(code, raw, rels)
        assert stats['relocation_qualified']
        sites = guard['incoming'](text, base, a, frames)
        assert [(s['caller'], s['site']) for s in sites] == callers
        assert _strict_all(s['opcode'] == 'call' for s in sites)
        print(hex(a), size, method, 'raw', stats['raw_equal_bytes'], 'calls', sites)
        tables = unwind(obj, fn, t, frame)
        assert tables['object_lsda'] == tables['target_lsda'] and len(tables['object_lsda']) == {BULK: 208, PROMOTE: 96, NEXT: 0}[a]
        print('unwind', tables)
        edges = EDGES[a]
        twins = guard['twins'](text, base, code, rels, frames)
        assert [twin['start'] for twin in twins if twin['slots'] == edges] == [a]
        assert len(twins) == 1
        print('layout peers', [hex(twin['start']) for twin in twins])
        refs = []
        for (x, k, s, add), dest in zip(reloc, edges, strict=True):
            label = s.name or obj.sections[s['st_shndx']].name
            assert add == -4 and bindings.setdefault(label, dest) == dest
            helper, data = [], None
            if dest in LOCATIONS or dest in STRINGS:
                assert k == 2 and raw[x-3:x] in (bytes.fromhex('488d3d'), bytes.fromhex('488d15'))
                data = check_data(t, obj, s, dest)
                resolved = dest
            else:
                assert ROLES[dest] in label
                if dest in GOT or dest in IMPORTS:
                    assert k == 9
                    if dest == MALLOC and a == BULK:
                        assert raw[x-3:x] == bytes.fromhex('4c8b2d')
                    else:
                        assert raw[x-2:x] == bytes.fromhex('ff15')
                    resolved = IMPORTS.get(dest) or t.rel[dest]
                    assert resolved == GOT.get(dest, IMPORTS.get(dest))
                    assert dest in IMPORTS or resolved in index
                else:
                    assert k == 4 and raw[x-1] == 0xe8
                    resolved = dest
                    if dest != RESUME:
                        assert dest in index
                        helper = maps['child'](t, objects, label, dest)
                        assert len(helper) == 1
                        assert helper[0][-1] == (dest in (BULK, 0x2826370, 0x1c5d1b0, 0x26d0610, 0x2433960))
                        if dest == BULK:
                            assert label.removeprefix('.text.') == records[1]['symbol']
            refs.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helper, data=data))
            print(hex(x), k, hex(dest), resolved, ROLES.get(dest), helper, data)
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
        print('rejected shifts and length +/-1, bit mutations', size*8, 'redirects', len(rels))
        records.append(dict(start=a, end=a+size, frame=frame, symbol=name, callers=sites,
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=len(blob),
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables))
        blob += code
    negative = {}
    for key in ('Ayj6_T', 'TAhj20_yyET'):
        obj, fn = select(objects, PROMOTE, key, 'Ayjb_EAyj4_')
        assert fn[1] == select(objects, PROMOTE)[1][1]
        evidence = unwind(obj, fn, t, index[PROMOTE])
        assert (evidence['object_lsda'] == evidence['target_lsda']) == (key == 'TAhj20_yyET')
        for i in (2, 4, 7):
            dest = EDGES[PROMOTE][i]
            s = fn[2][i][2]
            label = s.name or obj.sections[s['st_shndx']].name
            result, = maps['child'](t, objects, label, dest)
            assert result[-1] == (i == 4 and key == 'TAhj20_yyET')
            evidence[hex(dest)] = result
        negative[key] = evidence
        print('control', key, evidence)
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, control=negative)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
