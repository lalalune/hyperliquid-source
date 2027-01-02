"""RE-001 #3906. Two complete insert_recursing bodies and their vacant entry callers."""
from pathlib import Path
import json
import runpy
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
shared = runpy.run_path('research/work-items/RE-001-foundation-insert-recursing/census.py')
v, guard, load = shared['v'], shared['guard'], shared['load']
fields, unwind = shared['fields'], shared['unwind']
WINDOW_PREFIX = 'node115-foundation-string-splits-'
CASES = {0x1c93e40: (5370, 'twap', 0x26dd870, 433, 5198),
         0x1c98c40: (5505, 'tagged', 0x26d7a10, 423, 5381)}
CALLERS = {0x26dd870: '5c6615913aa28a83ca962bea15cee4b638ee3d88af9c4dabdc1aefed51d161a7',
           0x26d7a10: 'a8c1782373b56fc3860ca2c6b8d19b41e63e4985f29172bdf2f7d1743de1653e'}
EDGES = {
    0x1c93e40: [
        0x64df568, 0x64df480, 0x64df508, 0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df508,
        0x64df568, 0x64df568, 0x64df568, 0x64df480, 0x5cd7d1, 0x641fb90, 0x64df730, 0x641fb60,
        0x64df570, 0x641fb78, 0x64df570, 0x64df490, 0x5cd7a9, 0x641fb48, 0x64df730, 0x641fb60,
        0x64df570, 0x64df490, 0x641faa0, 0x64df830, 0x64df490, 0x641fb00, 0x64df830, 0x641fad0,
        0x5cd71b, 0x641fae8, 0x4585c0, 0x64df730, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0,
        0x64df4a0, 0x64df4a0, 0x63f0a50,
    ],
    0x1c98c40: [
        0x64df568, 0x64df568, 0x64df480, 0x64df508, 0x64df508, 0x64df568, 0x64df568, 0x64df568,
        0x64df568, 0x64df480, 0x64df508, 0x64df508, 0x64df568, 0x64df568, 0x64df568, 0x64df480,
        0x5cd7d1, 0x641fb90, 0x64df730, 0x641fb60, 0x64df570, 0x641fb78, 0x64df570, 0x64df490,
        0x5cd7a9, 0x641fb48, 0x64df730, 0x641fb60, 0x64df570, 0x64df490, 0x641faa0, 0x64df830,
        0x64df490, 0x641fb00, 0x64df830, 0x641fad0, 0x5cd71b, 0x641fae8, 0x4585c0, 0x64df730,
        0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50,
    ],
}


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc insert_recursing, {label} layout ({a:#x})',
            component='foundation', dependency='rust-alloc', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def compare(t, index, objects, obj, fn, a, expected, callee=None):
    name, code, reloc, _, _ = fn
    frame = index[a]
    if not (frame['end'] == t.fde[a] == a+len(code)):
        raise AssertionError()
    raw, rels = t.read(a, len(code)), fields(fn)
    result = v.compare(code, raw, rels)
    if not (result['relocation_qualified']):
        raise AssertionError()
    u = unwind(obj, fn, t, frame)
    if not (u['object_lsda'] == u['target_lsda'] and len(u['object_lsda']) == (56 if callee else 168)):
        raise AssertionError()
    if not (u['object_cfi'] == u['target_cfi'] + ('00000000' if callee else '')):
        raise AssertionError()
    print(hex(a), len(code), v.sha(code), result['raw_equal_bytes'], result['non_relocation_bytes'], u)
    refs, bindings = [], {}
    for (x, k, s, add), dest in zip(reloc, expected, strict=True):
        label = s.name or obj.sections[s['st_shndx']].name
        if not (add == -4 and bindings.setdefault(label, dest) == dest):
            raise AssertionError()
        if not (guard['rel32'](raw, a, x) == dest):
            raise AssertionError()
        if k == 2:
            if not (raw[x-3:x].hex() in ('488d3d', '488d15', '488d0d')):
                raise AssertionError()
            resolved = shared['check_data'](t, objects, obj, s, dest)
        elif k == 9:
            if not (shared['ROLES'][dest] in label):
                raise AssertionError()
            if raw[x-2:x].hex() != 'ff15':
                if not (dest in shared['IMPORTS'] and raw[x-3:x].hex() in ('488b05', '488b2d', '4c8b25', '4c8b3d')):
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
                if not (x == 0x4c and label == callee and dest in CASES):
                    raise AssertionError()
            resolved = dest
        print(hex(x), k, label, hex(dest), resolved)
        refs.append(dict(destination=dest, symbol=label, resolved=resolved))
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
    records, blob = [], b''
    for a, (n, layout, caller, size, miss) in CASES.items():
        path = root/layout
        if not (not (path/'a').samefile(path/'b')):
            raise AssertionError()
        objects, hashes = load(path/'a')
        if not (hashes == load(path/'b')[1]):
            raise AssertionError()
        obj, fn = shared['select'](objects, shared['INSERT'], '5Value')
        if not (len(fn[1]) == n):
            raise AssertionError()
        row = compare(t, index, objects, obj, fn, a, EDGES[a])
        peers = guard['twins'](text, base, fn[1], fields(fn), frames)
        if not ([(x['start'], x['slots']) for x in peers] == [(a, EDGES[a])]):
            raise AssertionError()
        sites = guard['incoming'](text, base, a, frames)
        if not ([(x['site'], x['caller'], x['opcode']) for x in sites] == [(caller+0x4b, caller, 'call')]):
            raise AssertionError()
        print('caller', sites, 'unique masked peer', hex(a))
        parent, cf = shared['select'](objects, shared['ENTRY'], '5Value')
        if not (len(cf[1]) == size and v.sha(cf[1]) == CALLERS[caller]):
            raise AssertionError()
        edges = [a, 0x64df480, 0x64df490, 0x4585c0, 0x641fab8, 0x64df730, 0x64df4a0, 0x63f0a50]
        entry = compare(t, index, objects, parent, cf, caller, edges, fn[0])
        controls, negatives = load(path/'control')
        _, alt = shared['select'](controls, shared['INSERT'], '5Value')
        if not (len(alt[1]) == miss != n):
            raise AssertionError()
        print('import limit 10', miss, v.sha(alt[1]))
        row.update(source_offset=len(blob), objects=hashes, peers=peers, callers=sites, entry=entry,
                   control=dict(objects=negatives, length=miss, sha256=v.sha(alt[1]), relocations=fields(alt)))
        records.append(row)
        blob += fn[1]
    doc = dict(target_sha256=v.SHA, records=records)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(data)
        if not ((PACKET/name).read_bytes() == data):
            raise AssertionError()
        print(name, v.sha(data))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
