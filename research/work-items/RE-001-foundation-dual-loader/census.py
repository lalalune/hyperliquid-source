"""RE-001 #3906. Two bulk loaders with nested cleanup and distinct iterator layouts."""
import json
from pathlib import Path
import runpy
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
prior = runpy.run_path('research/work-items/RE-001-foundation-map-loaders/census.py')
shared, select = prior['shared'], prior['select']
v, guard, load = shared['v'], shared['guard'], shared['load']
fields, unwind = shared['fields'], shared['unwind']
WINDOW_PREFIX = 'node115-foundation-dual-loader-'
BULK, ITER, ROW = 0x1cee690, 0x2827840, 0x2783460
STRING = 0x1d1fe70
CASES = {BULK: (3024, 'u64 key, queues of 16 and 40 bytes'),
         STRING: (2904, 'String key, vector of 144-byte rows')}
EDGES = [
    0x64df508, 0x64df508, 0x64df568, 0x64df4a0, 0x2450bb0, 0x64df4a0, 0x244c5a0, 0x64df508,
    0x64df508, 0x64df480, 0x64df480, 0x64df480, 0x64df508, 0x2827840, 0x64df568, 0x64df568,
    0x64df508, 0x64df568, 0x5cd6a8, 0x641fa70, 0x64df730, 0x64df490, 0x5cd888, 0x641fbd8,
    0x64df730, 0x64df490, 0x4585c0, 0x641fae8, 0x64df730, 0x64df490, 0x641fb00, 0x64df830,
    0x64df4a0, 0x26a9d20, 0x64df4c0, 0x1c5cd80, 0x64df4c0, 0x1c5cd80, 0x1c58110, 0x63f0a50,
    0x64df4c0,
]
STR_EDGES = [
    0x64df508, 0x64df480, 0x266b3c0, 0x2826750, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df568,
    0x64df568, 0x64df508, 0x64df568, 0x64df508, 0x64df490, 0x5cd6a8, 0x641fa70, 0x64df730,
    0x64df490, 0x4585c0, 0x641fae8, 0x64df730, 0x5cd888, 0x641fbd8, 0x64df730, 0x64df490,
    0x641fb00, 0x64df830, 0x1c54640, 0x63f0a50, 0x64df4a0, 0x1c5fc90, 0x64df4a0, 0x1c5a210,
    0x63f0a50, 0x64df4c0,
]
HELPERS = {0x266b3c0: '8Iterator4next', 0x2826750: '8IntoIter', 0x1c54640: 'drop_in_placeT',
           0x1c5fc90: '5Value', 0x1c5a210: '15DedupSortedIter',
           0x2450bb0: '8IntoIterymE10dying_next', 0x244c5a0: '8IntoIterAyj4_mE10dying_next',
           ITER: '8IntoIterTy', 0x26a9d20: '5L1MapAyj4_m', 0x1c5cd80: '5Value',
           0x1c58110: '15DedupSortedIter'}


def resolve(objects, owner, label):
    group = [owner] if label.startswith('.text.') else objects
    (obj, fn), = [(o, f) for o in group for f in o.funcs if f[0] == label.removeprefix('.text.')]
    return obj, fn


def measure(t, fn, dest):
    size = t.fde[dest] - dest
    assert size == len(fn[1])
    raw, rels = t.read(dest, size), fields(fn)
    stats = v.compare(fn[1], raw, rels)
    print('helper', hex(dest), size, stats['raw_equal_bytes'], stats['relocation_qualified'], flush=True)
    return dict(size=size, symbol=fn[0], body=fn[1].hex(), source_sha256=v.sha(fn[1]),
                target_sha256=v.sha(raw), comparison=stats, relocations=rels,
                destinations=[guard['rel32'](raw, dest, x) for x, *_ in fn[2]])


def child(t, objects, owner, label, dest):
    assert HELPERS[dest] in label
    obj, fn = resolve(objects, owner, label)
    result = measure(t, fn, dest)
    stats = result['comparison']
    assert stats['relocation_qualified'] == (dest != ITER)
    if dest == ITER:
        assert stats['non_relocation_difference_offsets'] == list(range(41, 48))
        assert fn[1][41:45] == bytes.fromhex('4883c708')  # add rdi,8
        assert t.read(ITER+44, 4) == bytes.fromhex('0f1f4000')
        assert all('5Value' in fn[2][i][2].name for i in (0, 2))
    if dest == 0x1c58110:
        assert result['destinations'] == [ITER, 0x1c5cd80, 0x1c5cd80, 0x63f0a50, 0x64df4c0]
    if dest == 0x1c5cd80:
        assert result['destinations'] == [0x64df4a0, 0x2450bb0, 0x64df4a0, 0x244c5a0,
                                          0x1c54590, 0x63f0a50, 0x64df4c0]
    return result


def row_probe(root, t, index):
    objs, hashes = load(root/'row1')
    assert not (root/'row1').samefile(root/'row2') and hashes == load(root/'row2')[1]
    (o, f), = [(o, f) for o in objs for f in o.funcs if '8IntoIter' in f[0] and '3Row' in f[0]
               and 'drop_in_place' in f[0] and len(f[1]) == 194]
    it = measure(t, f, ITER)
    assert it['comparison']['relocation_qualified']
    assert it['destinations'] == [ROW, 0x64df4a0, ROW, 0x64df4a0, 0x63f0a50, 0x64df4c0]
    labels = [s.name or o.sections[s['st_shndx']].name for _, _, s, _ in f[2]]
    assert labels[0] == labels[2] and '3Row' in labels[0]
    owner, row = resolve(objs, o, labels[0])
    drop = measure(t, row, ROW)
    assert drop['comparison']['relocation_qualified']
    assert drop['destinations'] == [0x64df4a0, 0x2450bb0, 0x64df4a0, 0x244c5a0,
                                    0x2776290, 0x63f0a50, 0x64df4c0]
    for obj, fn, a, result in [(o, f, ITER, it), (owner, row, ROW, drop)]:
        u = unwind(obj, fn, t, index[a])
        assert u['object_cfi'] == u['target_cfi'] and u['object_lsda'] == u['target_lsda']
        result['unwind'] = u
    return dict(objects=hashes, iterator=it, row=drop)


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        assert row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc NodeRef::bulk_push, {label} ({a:#x})',
            component='foundation', dependency='rust-alloc', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def compare(t, index, objects, obj, fn, a, expected):
    name, code, reloc, _, _ = fn
    frame = index[a]
    assert frame['end'] == t.fde[a] == a+len(code)
    raw, rels = t.read(a, len(code)), fields(fn)
    result = v.compare(code, raw, rels)
    assert result['relocation_qualified']
    u = unwind(obj, fn, t, frame)
    assert u['object_lsda'] == u['target_lsda'] and len(u['object_lsda']) == {BULK: 184, STRING: 192}[a]
    assert u['object_cfi'] == u['target_cfi']
    print(hex(a), len(code), v.sha(code), result['raw_equal_bytes'], result['non_relocation_bytes'], u, flush=True)
    refs, bindings = [], {}
    for (x, k, s, add), dest in zip(reloc, expected, strict=True):
        label = s.name or obj.sections[s['st_shndx']].name
        assert add == -4 and bindings.setdefault(label, dest) == dest
        assert guard['rel32'](raw, a, x) == dest
        helper = None
        if k == 2:
            assert raw[x-3:x].hex() in ('488d3d', '488d15')
            resolved = shared['check_data'](t, objects, obj, s, dest)
        elif k == 9:
            assert shared['ROLES'][dest] in label
            if raw[x-2:x].hex() != 'ff15':
                loads = {BULK: {off: (0x64df508, '4c8b35') for off in (0x1da, 0x433, 0x453, 0x62c, 0x8c1)},
                         STRING: {0x118: (0x64df480, '4c8b35'), 0x551: (0x64df4a0, '4c8b25'),
                                  0x6d0: (0x64df508, '4c8b35')}}
                assert loads[a][x] == (dest, raw[x-3:x].hex())
            if dest in shared['IMPORTS']:
                resolved = shared['IMPORTS'][dest]
            else:
                resolved = t.rel[dest]
                assert resolved in index and resolved == shared['GOT'][dest]
        else:
            assert k == 4 and raw[x-1] == 0xe8
            if dest == shared['RESUME']:
                assert label == '_Unwind_Resume'
            else:
                helper = child(t, objects, obj, label, dest)
            resolved = dest
        print(hex(x), k, label, hex(dest), resolved, flush=True)
        refs.append(dict(destination=dest, symbol=label, resolved=resolved, helper=helper))
    offsets = [r['offset'] for r in rels]
    spans = list(zip([0]+[x+4 for x in offsets], offsets+[len(raw)]))

    def accepts(data):
        return len(data) == len(raw) and all(data[l:r] == code[l:r] for l, r in spans) and all(
            guard['rel32'](data, a, x) == d for x, d in zip(offsets, expected, strict=True))

    assert accepts(raw)
    assert not any(accepts(x) for x in (raw[:-1], raw+b'\0', t.read(a-1, len(raw)), t.read(a+1, len(raw))))
    for i in range(8*len(raw)):
        bad = bytearray(raw)
        bad[i//8] ^= 1 << (i%8)
        assert not accepts(bad)
    for x in offsets:
        bad = bytearray(raw)
        bad[x] ^= 1
        assert v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)
    print('rejected bit mutations', 8*len(raw), 'masked redirects', len(offsets), 'boundary controls 4', flush=True)
    return dict(start=a, end=frame['end'], frame=frame, symbol=name, source_body_sha256=v.sha(code),
                target_body_sha256=v.sha(raw), comparison=result, relocations=rels, references=refs, unwind=u)


def main(root):
    assert __debug__
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA
    print('RE-001 #3906 node #115', v.SHA, flush=True)
    frames = v.eh_frame_records(t.raw)[1]
    index = {frame['start']: frame for frame in frames}
    with Path('artifacts/node/115/hl-node').open('rb') as file:
        elf = v.ELFFile(file)
        sec = elf.get_section_by_name('.text')
        text, base = sec.data(), sec['sh_addr']
        resume = shared['RESUME']
        slot = resume+6+v.i32(t.read(resume, 6), 2)
        for va, symbol in {**shared['IMPORTS'], slot: '_Unwind_Resume'}.items():
            table, kind = ('.rela.plt', 7) if va == slot else ('.rela.dyn', 6)
            r, = [r for r in elf.get_section_by_name(table).iter_relocations() if r['r_offset'] == va]
            assert r['r_info_type'] == kind and r['r_addend'] == 0
            assert elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == symbol
            print('import', hex(va), symbol, flush=True)
    assert not (root/'a').samefile(root/'b')
    objects, hashes = load(root/'a')
    assert len(hashes) == 4 and load(root/'b')[1] == hashes
    obj, fn = select(objects)
    blob = fn[1]
    assert len(blob) == 3024 and base <= BULK < BULK+3024 <= base+len(text)
    peers = guard['twins'](text, base, blob, fields(fn), frames)
    assert [x['start'] for x in peers] == [BULK, 0x4cf8ae0] and peers[0]['slots'] == EDGES
    sites = guard['incoming'](text, base, BULK, frames)
    assert [(x['caller'], x['site'], x['opcode']) for x in sites] == [
        (0x23a1a30, 0x23a1b08, 'call'), (0x23b8640, 0x23b872e, 'call')]
    print('caller', sites, flush=True)
    row = compare(t, index, objects, obj, fn, BULK, EDGES)
    row.update(source_offset=0, callers=sites)
    controls = {}
    for mode, extent in [('low', 2734), ('high', 4822)]:
        other, shas = load(root/mode)
        _, alt = select(other)
        assert len(alt[1]) == extent != len(blob)
        print(mode, len(alt[1]), v.sha(alt[1]), flush=True)
        controls[mode] = dict(objects=shas, length=len(alt[1]), sha256=v.sha(alt[1]), relocations=fields(alt))
    assert not (root/'str1').samefile(root/'str2')
    objs, shas = load(root/'str1')
    assert len(shas) == 4 and shas == load(root/'str2')[1]
    owner, loader = select(objs)
    assert '6String' in loader[0] and len(loader[1]) == 2904
    copies = guard['twins'](text, base, loader[1], fields(loader), frames)
    assert [x['start'] for x in copies] == [STRING] and copies[0]['slots'] == STR_EDGES
    calls = guard['incoming'](text, base, STRING, frames)
    assert [(x['caller'], x['site'], x['opcode']) for x in calls] == [(0x23b4e80, 0x23b4f72, 'call')]
    print('caller', calls, flush=True)
    second = compare(t, index, objs, owner, loader, STRING, STR_EDGES)
    second.update(source_offset=len(blob), callers=calls)
    negative, alt_hashes = load(root/'wrong')
    _, wrong = select(negative)
    assert len(wrong[1]) == len(blob) and '6String' not in wrong[0]
    # The wrong key happens to give the exact extent of the other loader.
    stats = v.compare(wrong[1], t.read(BULK, len(blob)), fields(wrong))
    assert not stats['relocation_qualified']
    print('array key', len(wrong[1]), v.sha(wrong[1]), 'raw vs first loader', stats['raw_equal_bytes'], flush=True)
    controls['array'] = dict(objects=alt_hashes, length=len(wrong[1]), comparison_to_first=stats,
                             sha256=v.sha(wrong[1]), relocations=fields(wrong))
    blob += loader[1]
    doc = dict(target_sha256=v.SHA, records=[row, second], objects=hashes, string_objects=shas,
               peers=peers+copies, controls=controls, row_probe=row_probe(root, t, index))
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(data)
        assert (PACKET/name).read_bytes() == data
        print(name, v.sha(data), flush=True)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
