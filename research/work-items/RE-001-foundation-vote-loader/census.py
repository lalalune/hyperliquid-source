"""RE-001 #3906. Validator vote bulk load and its sorted iterator."""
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
WINDOW_PREFIX = 'node115-foundation-vote-loader-'
prior_vote = runpy.run_path('research/work-items/RE-001-foundation-dual-loader/census.py')
BULK = 0x1d2e500
CASES = {BULK: (2126, 'ValidatorL1VoteAction key and 128-byte tracker layout')}
EDGES = [
    0x64df508, 0x64df508, 0x64df568, 0x2672ee0, 0x64df480, 0x64df508, 0x64df508, 0x64df508,
    0x64df508, 0x64df508, 0x2823750, 0x1c5f5f0, 0x1c5e710, 0x1cbf350, 0x64df490, 0x5cd6a8,
    0x641fa70, 0x64df730, 0x64df490, 0x4585c0, 0x641fae8, 0x64df730, 0x64df490, 0x641fb00,
    0x64df830, 0x1c5e710, 0x64df4c0, 0x1c56860, 0x64df4c0, 0x64df4a0, 0x1c5e710, 0x1c5f5f0,
    0x64df4c0, 0x1c5e710, 0x1c5f5f0, 0x1c5ad50, 0x63f0a50, 0x64df4c0,
]
HELPERS = {0x2672ee0: '8Iterator4next', 0x2823750: '8IntoIter',
           0x1c5f5f0: '21ValidatorL1VoteAction', 0x1c5e710: '6Record',
           0x1cbf350: '15bulk_steal_left', 0x1c56860: '6option6Option',
           0x1c5ad50: '15DedupSortedIter'}
MISSES = {0x2672ee0: (4214, 841), 0x1c5f5f0: (1067, 82), 0x1c5e710: (217, 342)}
LOADS = {0x2cf: (0x64df480, '488b1d'), 0x3eb: (0x64df508, '488b05'),
         **{x: (0x64df508, '4c8b2d') for x in (0x115, 0x52b, 0x568, 0x57f)}}


def witness(t, dest, packet, filename):
    folder = PACKET.parent / ('RE-001-' + packet)
    doc = json.loads((folder / filename).read_bytes())
    assert doc['target_sha256'] == v.SHA
    rec, = [r for r in doc['records'] if r['start'] == dest]
    n = t.fde[dest] - dest
    pos = rec['source_offset']
    code = (folder / 'bodies.bin').read_bytes()[pos:pos+n]
    raw = t.read(dest, n)
    assert v.sha(code) == rec['source_body_sha256'] and v.sha(raw) == rec['target_body_sha256']
    stats = v.compare(code, raw, rec['relocations'])
    assert stats['relocation_qualified']
    print('independent', packet, hex(dest), n, stats['raw_equal_bytes'], flush=True)
    return dict(packet=packet, comparison=stats, source_sha256=v.sha(code))


def child(t, objects, owner, label, dest):
    assert HELPERS[dest] in label
    _, fn = prior_vote['resolve'](objects, owner, label)
    if dest in MISSES:
        sizes = len(fn[1]), t.fde[dest] - dest
        assert sizes == MISSES[dest]
        print('extent mismatch', hex(dest), sizes, flush=True)
        return dict(sizes=sizes, symbol=fn[0], source_sha256=v.sha(fn[1]),
                    target_sha256=v.sha(t.read(dest, sizes[1])), relocations=fields(fn))
    result = prior_vote['measure'](t, fn, dest)
    assert result['comparison']['relocation_qualified']
    if dest == 0x1c5ad50:
        assert result['destinations'] == [0x2823750, 0x1c5f5f0, 0x1c5e710, 0x1c5e710, 0x64df4c0,
                                          0x1c56860, 0x63f0a50, 0x64df4c0]
    if dest == 0x1c56860:
        assert result['destinations'] == [0x1c5f5f0, 0x1c5e710, 0x1c5e710, 0x63f0a50, 0x64df4c0]
    return result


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
    assert u['object_lsda'] == u['target_lsda'] and len(u['object_lsda']) == 224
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
                assert LOADS[x] == (dest, raw[x-3:x].hex())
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
    assert len(hashes) == 2 and load(root/'b')[1] == hashes
    obj, fn = select(objects)
    blob = fn[1]
    assert len(blob) == 2126 and base <= BULK < BULK+2126 <= base+len(text)
    peers = guard['twins'](text, base, blob, fields(fn), frames)
    assert [x['start'] for x in peers] == [BULK, 0x4caf6d0] and peers[0]['slots'] == EDGES
    sites = guard['incoming'](text, base, BULK, frames)
    assert [(x['caller'], x['site'], x['opcode']) for x in sites] == [
        (0x23a0ce0, 0x23a0daf, 'call')]
    caller = 0x23a0ce0
    doc = json.loads((PACKET.parent/'RE-001-node115-wide-vote-builders-2d9a9f0/census.json').read_bytes())
    assert doc['target_sha256'] == v.SHA
    builder, = [w for w in doc['windows'] if w['start'] == 0x2dacaf0]
    check = builder['helpers'][hex(caller)]
    assert check['status'] == 'qualified' and check['destinations'][2] == hex(BULK)
    assert t.fde[caller] == caller+402 and v.sha(t.read(caller, 402)) == check['target']
    witnesses = [witness(t, 0x2672ee0, 'node115-alt-vote-maps', 'records.json'),
                 witness(t, 0x1c5e710, 'foundation-vote-value', 'census.json')]
    assert '21ValidatorL1VoteAction' in fn[0] and '6Record' in fn[0]
    assert peers[1]['slots'] != EDGES
    print('caller', sites, flush=True)
    row = compare(t, index, objects, obj, fn, BULK, EDGES)
    row.update(source_offset=0, callers=sites)
    controls = {}
    for mode, extent in [('single', 6678), ('high', 1934)]:
        other, shas = load(root/mode)
        _, alt = select(other)
        assert len(alt[1]) == extent != len(blob)
        print(mode, len(alt[1]), v.sha(alt[1]), flush=True)
        controls[mode] = dict(objects=shas, length=len(alt[1]), sha256=v.sha(alt[1]), relocations=fields(alt))
    doc = dict(target_sha256=v.SHA, records=[row], objects=hashes, peers=peers,
               controls=controls, witnesses=witnesses)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(data)
        assert (PACKET/name).read_bytes() == data
        print(name, v.sha(data), flush=True)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
