"""RE-001 #3906. Distinguish zero-sized inner rows from the two positive-size queues."""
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
WINDOW_PREFIX = 'node115-foundation-unit-loader-'
BULK, PAIR = 0x1cdba00, 0x1c55120
CASES = {BULK: (3380, 'zero-sized second queue')}
EDGES = [
    0x64df4a0, 0x244be40, 0x24752b0, 0x64df480, 0x64df480, 0x64df480, 0x28256b0, 0x64df568,
    0x64df568, 0x64df508, 0x64df568, 0x64df508, 0x5cd6a8, 0x641fa70, 0x64df730, 0x64df490,
    0x5cd888, 0x641fbd8, 0x64df730, 0x64df490, 0x4585c0, 0x641fae8, 0x64df730, 0x64df490,
    0x641fb00, 0x64df830, 0x64df4a0, 0x24752b0, 0x64df4c0, PAIR, 0x64df4c0, PAIR, 0x1c5bfb0,
    0x63f0a50, 0x64df4c0,
]
HELPERS = {0x244be40: '10dying_next', 0x24752b0: '4Drop4drop', 0x28256b0: '8IntoIter',
           PAIR: 'drop_in_placeT', 0x1c5bfb0: '15DedupSortedIter'}


def child(t, objects, owner, label, dest):
    if not (HELPERS[dest] in label):
        raise AssertionError()
    name = label.removeprefix('.text.')
    group = [owner] if label.startswith('.text.') else objects
    (obj, fn), = [(o, f) for o in group for f in o.funcs if f[0] == name]
    size = t.fde[dest] - dest
    if not (size == len(fn[1])):
        raise AssertionError()
    raw, rels = t.read(dest, size), fields(fn)
    stats = v.compare(fn[1], raw, rels)
    if not (stats['relocation_qualified'] == (dest != PAIR)):
        raise AssertionError()
    result = dict(size=size, source_sha256=v.sha(fn[1]), target_sha256=v.sha(raw),
                  comparison=stats, relocations=rels)
    if dest == PAIR:
        # Preserve the linked-symbol failure. A second CGU's local copy is a separate test.
        stem = name.split('.llvm.')[0]
        other, = [f for o in objects if o is not obj for f in o.funcs if f[0].split('.llvm.')[0] == stem]
        if not (name != other[0] and len(other[1]) == len(fn[1]) == 255):
            raise AssertionError()
        alt = v.compare(other[1], raw, fields(other))
        if not (stats['equal_non_relocation_bytes'] == 122 and alt['relocation_qualified']):
            raise AssertionError()
        slots = [guard['rel32'](raw, dest, x) for x, *_ in other[2]]
        if not (slots == [0x64df4a0, 0x244be40, 0x24752b0, 0x24752b0, 0x63f0a50, 0x64df4c0]):
            raise AssertionError()
        result['alternative'] = dict(symbol=other[0], body=other[1].hex(), referenced_body=fn[1].hex(),
                                     comparison=alt, relocations=fields(other), destinations=slots)
        print('other CGU', alt['raw_equal_bytes'], other[0], [hex(x) for x in slots])
    else:
        result['destinations'] = [guard['rel32'](raw, dest, x) for x, *_ in fn[2]]
    print('helper', hex(dest), size, stats['raw_equal_bytes'], stats['relocation_qualified'])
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
                if not ((x, dest, raw[x-3:x].hex()) == (0x955, 0x64df508, '4c8b2d')):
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
    if not (len(blob) == 3380 and base <= BULK < BULK+3380 <= base+len(text)):
        raise AssertionError()
    peers = guard['twins'](text, base, blob, fields(fn), frames)
    if not ([x['start'] for x in peers] == [BULK, 0x4cd28c0] and peers[0]['slots'] == EDGES):
        raise AssertionError()
    sites = guard['incoming'](text, base, BULK, frames)
    if not ([(x['caller'], x['site'], x['opcode']) for x in sites] == [(0x23b7e60, 0x23b7f39, 'call')]):
        raise AssertionError()
    print('caller', sites)
    row = compare(t, index, objects, obj, fn, BULK, EDGES)
    row.update(source_offset=0, callers=sites)
    controls = {}
    for mode in ('empty', 'high'):
        other, shas = load(root/mode)
        _, alt = select(other)
        if mode == 'empty':
            if not (alt[1] == blob and fields(alt) == fields(fn) and '5Never' in alt[0]):
                raise AssertionError()
        else:
            if not (len(alt[1]) == 4217):
                raise AssertionError()
        print(mode, len(alt[1]), v.sha(alt[1]))
        controls[mode] = dict(objects=shas, length=len(alt[1]), sha256=v.sha(alt[1]), relocations=fields(alt))
    doc = dict(target_sha256=v.SHA, records=[row], objects=hashes, peers=peers, controls=controls)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(data)
        if not ((PACKET/name).read_bytes() == data):
            raise AssertionError()
        print(name, v.sha(data))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
