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
    if not (doc['target_sha256'] == v.SHA):
        raise AssertionError()
    rec, = [r for r in doc['records'] if r['start'] == dest]
    n = t.fde[dest] - dest
    pos = rec['source_offset']
    code = (folder / 'bodies.bin').read_bytes()[pos:pos+n]
    raw = t.read(dest, n)
    if not (v.sha(code) == rec['source_body_sha256'] and v.sha(raw) == rec['target_body_sha256']):
        raise AssertionError()
    stats = v.compare(code, raw, rec['relocations'])
    if not (stats['relocation_qualified']):
        raise AssertionError()
    print('independent', packet, hex(dest), n, stats['raw_equal_bytes'])
    return dict(packet=packet, comparison=stats, source_sha256=v.sha(code))


def child(t, objects, owner, label, dest):
    if not (HELPERS[dest] in label):
        raise AssertionError()
    _, fn = prior_vote['resolve'](objects, owner, label)
    if dest in MISSES:
        sizes = len(fn[1]), t.fde[dest] - dest
        if not (sizes == MISSES[dest]):
            raise AssertionError()
        print('extent mismatch', hex(dest), sizes)
        return dict(sizes=sizes, symbol=fn[0], source_sha256=v.sha(fn[1]),
                    target_sha256=v.sha(t.read(dest, sizes[1])), relocations=fields(fn))
    result = prior_vote['measure'](t, fn, dest)
    if not (result['comparison']['relocation_qualified']):
        raise AssertionError()
    if dest == 0x1c5ad50:
        if not (result['destinations'] == [0x2823750, 0x1c5f5f0, 0x1c5e710, 0x1c5e710, 0x64df4c0,
                                          0x1c56860, 0x63f0a50, 0x64df4c0]):
            raise AssertionError()
    if dest == 0x1c56860:
        if not (result['destinations'] == [0x1c5f5f0, 0x1c5e710, 0x1c5e710, 0x63f0a50, 0x64df4c0]):
            raise AssertionError()
    return result


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)):
            raise AssertionError()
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
    if not (frame['end'] == t.fde[a] == a+len(code)):
        raise AssertionError()
    raw, rels = t.read(a, len(code)), fields(fn)
    result = v.compare(code, raw, rels)
    if not (result['relocation_qualified']):
        raise AssertionError()
    u = unwind(obj, fn, t, frame)
    if not (u['object_lsda'] == u['target_lsda'] and len(u['object_lsda']) == 224):
        raise AssertionError()
    if not (u['object_cfi'] == u['target_cfi']):
        raise AssertionError()
    print(hex(a), len(code), v.sha(code), result['raw_equal_bytes'], result['non_relocation_bytes'], u)
    refs, bindings = [], {}
    for (x, k, s, add), dest in zip(reloc, expected, strict=True):
        label = s.name or obj.sections[s['st_shndx']].name
        if not (add == -4 and bindings.setdefault(label, dest) == dest):
            raise AssertionError()
        if not (guard['rel32'](raw, a, x) == dest):
            raise AssertionError()
        helper = None
        if k == 2:
            if not (raw[x-3:x].hex() in ('488d3d', '488d15')):
                raise AssertionError()
            resolved = shared['check_data'](t, objects, obj, s, dest)
        elif k == 9:
            if not (shared['ROLES'][dest] in label):
                raise AssertionError()
            if raw[x-2:x].hex() != 'ff15':
                if not (LOADS[x] == (dest, raw[x-3:x].hex())):
                    raise AssertionError()
            if dest in shared['IMPORTS']:
                resolved = shared['IMPORTS'][dest]
            else:
                resolved = t.rel[dest]
                if not (resolved in index and resolved == shared['GOT'][dest]):
                    raise AssertionError()
        else:
            if not (k == 4 and raw[x-1] == 0xe8):
                raise AssertionError()
            if dest == shared['RESUME']:
                if not (label == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                helper = child(t, objects, obj, label, dest)
            resolved = dest
        print(hex(x), k, label, hex(dest), resolved)
        refs.append(dict(destination=dest, symbol=label, resolved=resolved, helper=helper))
    offsets = [r['offset'] for r in rels]
    spans = list(zip([0]+[x+4 for x in offsets], offsets+[len(raw)]))

    def accepts(data):
        return len(data) == len(raw) and all(data[l:r] == code[l:r] for l, r in spans) and all(
            guard['rel32'](data, a, x) == d for x, d in zip(offsets, expected, strict=True))

    if not (accepts(raw)):
        raise AssertionError()
    if not (not any(accepts(x) for x in (raw[:-1], raw+b'\0', t.read(a-1, len(raw)), t.read(a+1, len(raw))))):
        raise AssertionError()
    for i in range(8*len(raw)):
        bad = bytearray(raw)
        bad[i//8] ^= 1 << (i%8)
        if not (not accepts(bad)):
            raise AssertionError()
    for x in offsets:
        bad = bytearray(raw)
        bad[x] ^= 1
        if not (v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)):
            raise AssertionError()
    print('rejected bit mutations', 8*len(raw), 'masked redirects', len(offsets), 'boundary controls 4')
    return dict(start=a, end=frame['end'], frame=frame, symbol=name, source_body_sha256=v.sha(code),
                target_body_sha256=v.sha(raw), comparison=result, relocations=rels, references=refs, unwind=u)


def main(root):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print('RE-001 #3906 node #115', v.SHA)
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
            if not (r['r_info_type'] == kind and r['r_addend'] == 0):
                raise AssertionError()
            if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == symbol):
                raise AssertionError()
            print('import', hex(va), symbol)
    if not (not (root/'a').samefile(root/'b')):
        raise AssertionError()
    objects, hashes = load(root/'a')
    if not (len(hashes) == 2 and load(root/'b')[1] == hashes):
        raise AssertionError()
    obj, fn = select(objects)
    blob = fn[1]
    if not (len(blob) == 2126 and base <= BULK < BULK+2126 <= base+len(text)):
        raise AssertionError()
    peers = guard['twins'](text, base, blob, fields(fn), frames)
    if not ([x['start'] for x in peers] == [BULK, 0x4caf6d0] and peers[0]['slots'] == EDGES):
        raise AssertionError()
    sites = guard['incoming'](text, base, BULK, frames)
    if not ([(x['caller'], x['site'], x['opcode']) for x in sites] == [
        (0x23a0ce0, 0x23a0daf, 'call')]):
        raise AssertionError()
    caller = 0x23a0ce0
    doc = json.loads((PACKET.parent/'RE-001-node115-wide-vote-builders-2d9a9f0/census.json').read_bytes())
    if not (doc['target_sha256'] == v.SHA):
        raise AssertionError()
    builder, = [w for w in doc['windows'] if w['start'] == 0x2dacaf0]
    check = builder['helpers'][hex(caller)]
    if not (check['status'] == 'qualified' and check['destinations'][2] == hex(BULK)):
        raise AssertionError()
    if not (t.fde[caller] == caller+402 and v.sha(t.read(caller, 402)) == check['target']):
        raise AssertionError()
    witnesses = [witness(t, 0x2672ee0, 'node115-alt-vote-maps', 'records.json'),
                 witness(t, 0x1c5e710, 'foundation-vote-value', 'census.json')]
    if not ('21ValidatorL1VoteAction' in fn[0] and '6Record' in fn[0]):
        raise AssertionError()
    if not (peers[1]['slots'] != EDGES):
        raise AssertionError()
    print('caller', sites)
    row = compare(t, index, objects, obj, fn, BULK, EDGES)
    row.update(source_offset=0, callers=sites)
    controls = {}
    for mode, extent in [('single', 6678), ('high', 1934)]:
        other, shas = load(root/mode)
        _, alt = select(other)
        if not (len(alt[1]) == extent != len(blob)):
            raise AssertionError()
        print(mode, len(alt[1]), v.sha(alt[1]))
        controls[mode] = dict(objects=shas, length=len(alt[1]), sha256=v.sha(alt[1]), relocations=fields(alt))
    doc = dict(target_sha256=v.SHA, records=[row], objects=hashes, peers=peers,
               controls=controls, witnesses=witnesses)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(data)
        if not ((PACKET/name).read_bytes() == data):
            raise AssertionError()
        print(name, v.sha(data))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
