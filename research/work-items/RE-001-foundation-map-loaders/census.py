"""RE-001 #3906. Two bulk loaders with the same 32-byte key and two-map value model."""
import json
from pathlib import Path
import runpy
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
shared = runpy.run_path('research/work-items/RE-001-foundation-insert-recursing/census.py')
v, guard, load = shared['v'], shared['guard'], shared['load']
fields, unwind = shared['fields'], shared['unwind']
WINDOW_PREFIX = 'node115-foundation-map-loaders-'
CASES = {
    0x1cfc450: (3539, 'paired maps', [(0x23a3660, 0x23a3739), (0x23a5cb0, 0x23a5d9f)], 0x1c5d3b0),
    0x1d3caf0: (3539, 'paired maps', [(0x23a6eb0, 0x23a6f89), (0x23b91b0, 0x23b929f)], 0x1c5c640),
}
EDGES = {a: [
    0x64df4a0, 0x24444f0, 0x64df4a0, 0x2448aa0, 0x64df480, 0x64df480, 0x64df480, 0x2826ac0,
    0x64df568, 0x64df568, 0x64df508, 0x64df568, 0x64df508, 0x5cd6a8, 0x641fa70, 0x64df730,
    0x64df490, 0x5cd888, 0x641fbd8, 0x64df730, 0x64df490, 0x4585c0, 0x641fae8, 0x64df730,
    0x64df490, 0x641fb00, 0x64df830, 0x64df4a0, 0x26aa660, 0x64df4c0, 0x1c560a0, 0x64df4c0,
    0x1c560a0, cleanup, 0x63f0a50, 0x64df4c0,
] for a, (_, _, _, cleanup) in CASES.items()}
shared['STRINGS'].update({0x5cd6a8: b'assertion failed: len > 0',
                          0x5cd888: b'assertion failed: old_left_len >= count'})
shared['LOCATIONS'].update({0x641fa70: (367, 9), 0x641fbd8: (1538, 13)})
HELPERS = {0x24444f0: '10dying_next', 0x2448aa0: '10dying_next', 0x2826ac0: '8IntoIter',
           0x26aa660: '5L1Map', 0x1c560a0: '10ValueState',
           0x1c5d3b0: '15DedupSortedIter', 0x1c5c640: '15DedupSortedIter'}


def select(objects):
    (o, fn), = [(o, f) for o in objects for f in o.funcs if '9bulk_push' in f[0]]
    return o, fn


def child(t, objects, owner, label, dest):
    if not (HELPERS[dest] in label):
        raise AssertionError()
    group = [owner] if label.startswith('.text.') else objects
    (o, f), = [(o, f) for o in group for f in o.funcs if f[0] == label.removeprefix('.text.')]
    size = t.fde[dest] - dest
    if not (size == len(f[1])):
        raise AssertionError()
    raw, rels = t.read(dest, size), fields(f)
    stats = v.compare(f[1], raw, rels)
    if not (stats['relocation_qualified']):
        raise AssertionError()
    destinations = [guard['rel32'](raw, dest, x) for x, *_ in f[2]]
    if dest in (0x1c5d3b0, 0x1c5c640):
        if not (destinations == [0x2826ac0, 0x1c560a0, 0x1c560a0, 0x63f0a50, 0x64df4c0]):
            raise AssertionError()
    if dest == 0x1c560a0:
        if not (destinations[1:4] == [0x24444f0, 0x64df4a0, 0x2448aa0]):
            raise AssertionError()
    print('helper', hex(dest), size, stats['raw_equal_bytes'], [hex(d) for d in destinations])
    return dict(size=size, source_sha256=v.sha(f[1]), target_sha256=v.sha(raw), comparison=stats,
                destinations=destinations, relocations=rels)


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
    if not (u['object_lsda'] == u['target_lsda'] and len(u['object_lsda']) == 176):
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
                if not ((x, dest, raw[x-3:x].hex()) == (0x9f8, 0x64df508, '4c8b2d')):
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
    if not (len(offsets) == 36 and offsets[-3] == 0xdbf):
        raise AssertionError()
    peer, = [b for b in CASES if b != a]
    if not ([x for x, d, e in zip(offsets, expected, EDGES[peer], strict=True) if d != e] == [0xdbf]):
        raise AssertionError()
    bad = bytearray(raw)
    struct.pack_into('<i', bad, 0xdbf, CASES[peer][3]-a-0xdbf-4)
    if not (v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)):
        raise AssertionError()
    print('rejected peer cleanup', hex(CASES[peer][3]))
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
    if not (len(hashes) == 4 and load(root/'b')[1] == hashes):
        raise AssertionError()
    obj, fn = select(objects)
    blob = fn[1]
    peers = guard['twins'](text, base, blob, fields(fn), frames)
    if not ([x['start'] for x in peers] == [*CASES, 0x4cccd80, 0x4d12930]):
        raise AssertionError()
    records, controls = [], {}
    for mode, size in [('low', 3387), ('high', 5140)]:
        other, shas = load(root/mode)
        _, alt = select(other)
        if not (len(alt[1]) == size != len(blob)):
            raise AssertionError()
        print(mode, size, v.sha(alt[1]))
        controls[mode] = dict(objects=shas, length=size, sha256=v.sha(alt[1]), relocations=fields(alt))
    for a, (n, _, callers, _) in CASES.items():
        if not (len(blob) == n and base <= a < a+n <= base+len(text)):
            raise AssertionError()
        if not ([x['slots'] for x in peers if x['start'] == a] == [EDGES[a]]):
            raise AssertionError()
        sites = guard['incoming'](text, base, a, frames)
        if not ([(x['caller'], x['site']) for x in sites] == callers):
            raise AssertionError()
        if not (all(x['opcode'] == 'call' for x in sites)):
            raise AssertionError()
        print('calls', sites)
        row = compare(t, index, objects, obj, fn, a, EDGES[a])
        row.update(source_offset=0, callers=sites)
        records.append(row)
    doc = dict(target_sha256=v.SHA, records=records, objects=hashes, peers=peers, controls=controls)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(data)
        if not ((PACKET/name).read_bytes() == data):
            raise AssertionError()
        print(name, v.sha(data))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
