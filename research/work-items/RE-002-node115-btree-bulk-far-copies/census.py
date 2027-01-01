"""RE-002 #11390. The two far copies of the paired-map BTreeMap bulk_push of node #115.

RE-001-foundation-map-loaders compiled one post-ThinLTO NodeRef::bulk_push body and registered it at 0x1cfc450 and
0x1d3caf0. Its twin scan also finds 0x4cccd80 and 0x4d12930, which it leaves out. This census compares the same
compiled body against those two FDEs: every byte outside the 36 relocation fields, the CFI and the LSDA must be
equal, every field must resolve to a consistent destination, and each direct-call helper the far copies use must
equal the compiled helper outside its own fields. Nothing is executed.

Usage: python3 -B census.py BUILD [--write], BUILD made by RE-001-foundation-map-loaders/build.sh.
"""
import json
from pathlib import Path
import runpy
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
ml = runpy.run_path('research/work-items/RE-001-foundation-map-loaders/census.py')
shared = ml['shared']
v, guard, load, fields, unwind = ml['v'], ml['guard'], ml['load'], ml['fields'], ml['unwind']
WINDOW_PREFIX = 'node115-btree-bulk-far-copies-'
NEAR = 0x1cfc450
# start: (length, callers (FDE start, call site), final iterator cleanup)
CASES = {
    0x4cccd80: (3539, [(0x5168f60, 0x516904f), (0x516b470, 0x516b549)], 0x4c329a0),
    0x4d12930: (3539, [(0x516a0c0, 0x516a199), (0x516cfe0, 0x516d0cf)], 0x4c31a90),
}
# Far-context destination of each near-context referent of 0x1cfc450 (GOT slots and imports are shared).
FAR = {0x24444f0: 0x51dfbc0, 0x2448aa0: 0x51dda90, 0x2826ac0: 0x59d3350, 0x26aa660: 0x4de9140,
       0x1c560a0: 0x4c2ba80, 0x5cd6a8: 0x913338, 0x641fa70: 0x649a468, 0x5cd888: 0x913518,
       0x641fbd8: 0x649a5d0, 0x641fae8: 0x649a4e0, 0x641fb00: 0x649a4f8}
EDGES = {a: [cleanup if d == ml['CASES'][NEAR][3] else FAR.get(d, d) for d in ml['EDGES'][NEAR]]
         for a, (_, _, cleanup) in CASES.items()}
shared['STRINGS'].update({0x913338: b'assertion failed: len > 0',
                          0x913518: b'assertion failed: old_left_len >= count'})
shared['LOCATIONS'].update({0x649a468: (367, 9), 0x649a5d0: (1538, 13), 0x649a4e0: (698, 9), 0x649a4f8: (240, 77)})
ml['HELPERS'].update({0x51dfbc0: '10dying_next', 0x51dda90: '10dying_next', 0x59d3350: '8IntoIter',
                      0x4de9140: '5L1Map', 0x4c2ba80: '10ValueState',
                      0x4c329a0: '15DedupSortedIter', 0x4c31a90: '15DedupSortedIter'})


def helper(t, objects, obj, label, dest):
    row = ml['child'](t, objects, obj, label, dest)
    d = row['destinations']
    if dest in (0x4c329a0, 0x4c31a90):
        assert d == [0x59d3350, 0x4c2ba80, 0x4c2ba80, 0x63f0a50, 0x64df4c0]
    if dest == 0x4c2ba80:
        assert d[1:4] == [0x51dfbc0, 0x64df4a0, 0x51dda90]
    if dest == 0x4de9140:
        assert d == [0x64df4a0, 0x51dda90]
    if dest == 0x59d3350:
        # The near IntoIter drop 0x2826ac0 calls the element drop 0x277ab00; the far one calls its copy 0x594d6e0.
        assert d == [0x594d6e0, 0x64df4a0, 0x594d6e0, 0x64df4a0, 0x63f0a50, 0x64df4c0]
    return row


def compare(t, index, objects, obj, fn, a, expected):
    name, code, reloc, _, _ = fn
    frame = index[a]
    assert frame['end'] == t.fde[a] == a+len(code)
    raw, rels = t.read(a, len(code)), fields(fn)
    result = v.compare(code, raw, rels)
    assert result['relocation_qualified']
    u = unwind(obj, fn, t, frame)
    assert u['object_lsda'] == u['target_lsda'] and len(u['object_lsda']) == 176
    assert u['object_cfi'] == u['target_cfi']
    print(hex(a), len(code), v.sha(code), 'raw equal', result['raw_equal_bytes'],
          'outside fields', result['non_relocation_bytes'])
    refs, bindings = [], {}
    for (x, k, s, add), dest in zip(reloc, expected, strict=True):
        label = s.name or obj.sections[s['st_shndx']].name
        assert add == -4 and bindings.setdefault(label, dest) == dest
        assert guard['rel32'](raw, a, x) == dest
        row = None
        if k == 2:
            assert raw[x-3:x].hex() in ('488d3d', '488d15')
            resolved = shared['check_data'](t, objects, obj, s, dest)
        elif k == 9:
            assert shared['ROLES'][dest] in label
            if raw[x-2:x].hex() != 'ff15':
                assert (x, dest, raw[x-3:x].hex()) == (0x9f8, 0x64df508, '4c8b2d')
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
                row = helper(t, objects, obj, label, dest)
            resolved = dest
        print(hex(x), k, label[:90], hex(dest), resolved if not isinstance(resolved, dict) else resolved['line_column'])
        refs.append(dict(destination=dest, symbol=label, resolved=resolved, helper=row))
    offsets = [r['offset'] for r in rels]
    spans = list(zip([0]+[x+4 for x in offsets], offsets+[len(raw)]))

    def accepts(data, edges=expected):
        return len(data) == len(raw) and all(data[l:r] == code[l:r] for l, r in spans) and all(
            guard['rel32'](data, a, x) == d for x, d in zip(offsets, edges, strict=True))

    assert accepts(raw)
    assert not any(accepts(x) for x in (raw[:-1], raw+b'\0', t.read(a-1, len(raw)), t.read(a+1, len(raw))))
    for i in range(8*len(raw)):
        bad = bytearray(raw)
        bad[i//8] ^= 1 << (i % 8)
        assert not accepts(bad)
    for x in offsets:
        bad = bytearray(raw)
        bad[x] ^= 1
        assert v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)
    assert len(offsets) == 36 and offsets[-3] == 0xdbf
    # Controls: the other far copy's cleanup, and the near-context destinations, are refused.
    peer, = [b for b in CASES if b != a]
    assert [x for x, d, e in zip(offsets, expected, EDGES[peer], strict=True) if d != e] == [0xdbf]
    bad = bytearray(raw)
    struct.pack_into('<i', bad, 0xdbf, CASES[peer][2]-a-0xdbf-4)
    assert v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)
    near = ml['EDGES'][NEAR]
    moved = [x for x, d, e in zip(offsets, expected, near, strict=True) if d != e]
    assert len(moved) == 13  # seven direct calls (six helpers) and six data referents
    bad = bytearray(raw)
    for x, e in zip(offsets, near, strict=True):
        struct.pack_into('<i', bad, x, e-a-x-4)
    assert v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad) and accepts(bad, near)
    print('rejected peer cleanup', hex(CASES[peer][2]), 'and the near-context destinations at', len(moved), 'fields')
    print('rejected bit mutations', 8*len(raw), 'masked redirects', len(offsets), 'boundary controls 4')
    return dict(start=a, end=frame['end'], frame=frame, symbol=name, source_body_sha256=v.sha(code),
                target_body_sha256=v.sha(raw), comparison=result, relocations=rels, references=refs, unwind=u,
                near_context_fields=moved)


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n = CASES[a][0]
        assert row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc NodeRef::bulk_push, paired maps, far-context copy of 0x1cfc450 ({a:#x})',
            component='foundation', dependency='rust-alloc', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def main(root):
    assert __debug__
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA
    print('RE-002 #11390 node #115', v.SHA)
    frames = v.eh_frame_records(t.raw)[1]
    index = {frame['start']: frame for frame in frames}
    with Path('artifacts/node/115/hl-node').open('rb') as file:
        elf = v.ELFFile(file)
        sec = elf.get_section_by_name('.text')
        text, base = sec.data(), sec['sh_addr']
    assert not (root/'a').samefile(root/'b')
    objects, hashes = load(root/'a')
    assert len(hashes) == 4 and load(root/'b')[1] == hashes
    obj, fn = ml['select'](objects)
    blob = fn[1]
    prior = json.loads((ROOT/'research/work-items/RE-001-foundation-map-loaders/census.json').read_bytes())
    assert v.sha(blob) == prior['records'][0]['source_body_sha256'] and prior['objects'] == hashes
    peers = guard['twins'](text, base, blob, fields(fn), frames)
    assert [x['start'] for x in peers] == [*ml['CASES'], *CASES]
    records = []
    for a, (n, callers, _) in CASES.items():
        assert len(blob) == n and base <= a < a+n <= base+len(text)
        assert [x['slots'] for x in peers if x['start'] == a] == [EDGES[a]]
        sites = guard['incoming'](text, base, a, frames)
        assert [(x['caller'], x['site']) for x in sites] == callers
        assert all(x['opcode'] == 'call' for x in sites)
        print('calls', [(hex(x['caller']), hex(x['site'])) for x in sites])
        row = compare(t, index, objects, obj, fn, a, EDGES[a])
        row.update(source_offset=0, callers=sites)
        records.append(row)
    doc = dict(target_sha256=v.SHA, records=records, objects=hashes, peers=peers,
               source='research/work-items/RE-001-foundation-map-loaders/bodies.bin')
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(data)
        assert (PACKET/name).read_bytes() == data
        print(name, v.sha(data))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
