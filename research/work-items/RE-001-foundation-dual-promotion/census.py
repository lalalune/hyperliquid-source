"""RE-001 #3906. Verify the 168-byte deque promotion and adjacent witnesses."""
import json
from pathlib import Path
import runpy
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
ITEMS = Path('research/work-items')
pair = runpy.run_path(str(ITEMS/'RE-001-foundation-unwind-pair/census.py'))
dual = runpy.run_path(str(ITEMS/'RE-001-foundation-dual-loader/census.py'))
v, guard, fields = pair['v'], pair['guard'], pair['fields']
load, unwind = pair['load'], pair['unwind']
WINDOW_PREFIX = 'node115-foundation-dual-promotion-'
ENTRY, PROMOTE, COLLECT, BULK = 0x2dbc240, 0x23b8640, 0x237cd20, 0x1cee690
CASES = {PROMOTE: (433, 'BTreeMap::from_iter from deque, 168-byte row')}
EDGES = [COLLECT, 0x64df480, BULK, 0x64df4a0, 0x26cb410, 0x64df490, 0x64e5950,
         0x2428080, 0x64df4c0, 0x2428080, 0x63f0a50, 0x64df4c0]
GOT = {**pair['GOT'], 0x64e5950: 0x4f3f380}
ROLES = {**pair['ROLES'], COLLECT: 'SpecFromIter', BULK: 'bulk_push', 0x64e5950: 'driftsort_main',
         0x26cb410: 'insertion_sort_shift_left', 0x2428080: '3vec3Vec'}
WITNESSES = {ENTRY: 'RE-008-node115-l1map-entry-global-layouts',
             COLLECT: 'RE-001-foundation-deque-collect', BULK: 'RE-001-foundation-dual-loader'}


def witness(t, a):
    folder = ITEMS/WITNESSES[a]
    doc = json.loads((folder/('records.json' if a == ENTRY else 'census.json')).read_bytes())
    if not (doc['target_sha256'] == v.SHA):
        raise AssertionError()
    r, = [x for x in doc['records'] if x['start'] == a]
    size = t.fde[a]-a
    if not (t.fde[a] == r['end']):
        raise AssertionError()
    if a == ENTRY:
        code = bytes.fromhex((folder/'source-g_u64_mm.hex').read_text())
        slots = [int(x['resolved_va'], 16) for x in r['resolved_relocations']]
        if not (slots[r['relocations'].index(dict(offset=309, kind=4, width=4, addend=-4))] == PROMOTE):
            raise AssertionError()
    else:
        off = r['source_offset']
        code = (folder/'bodies.bin').read_bytes()[off:off+size]
        slots = [x['destination'] for x in r['references']]
        if not (any(x['caller'] == PROMOTE for x in r['callers'])):
            raise AssertionError()
    raw = t.read(a, size)
    if not (v.sha(code) == r['source_body_sha256'] and v.sha(raw) == r['target_body_sha256']):
        raise AssertionError()
    cmp = v.compare(code, raw, r['relocations'])
    if not (cmp['relocation_qualified']):
        raise AssertionError()
    if not ([guard['rel32'](raw, a, x['offset']) for x in r['relocations']] == slots):
        raise AssertionError()
    print('witness', hex(a), size, cmp['raw_equal_bytes'], [hex(x) for x in slots])
    return dict(start=a, size=size, packet=folder.name, source=v.sha(code), target=v.sha(raw), slots=slots)


def select(objects):
    return pair['select'](objects, pair['RECORD'])


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc {label} ({a:#x})',
            component='foundation', dependency='rust-alloc', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def main(root):
    if not (__debug__ and not (root/'a').samefile(root/'b')):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA == guard['DIGEST']):
        raise AssertionError()
    print('RE-001 #3906 node #115', v.SHA)
    adjacent = [witness(t, a) for a in WITNESSES]
    objs, hashes = load(root/'a')
    if not (len(hashes) == 4 and hashes == load(root/'b')[1]):
        raise AssertionError()
    obj, fn = select(objs)
    name, code, reloc, _, _ = fn
    a, size = PROMOTE, len(code)
    frames = v.eh_frame_records(t.raw)[1]
    index = {f['start']: f for f in frames}
    if not (size == 433 and index[a]['end'] == t.fde[a] == a+size):
        raise AssertionError()
    raw, rels = t.read(a, size), fields(fn)
    result = v.compare(code, raw, rels)
    if not (result['relocation_qualified']):
        raise AssertionError()
    print(hex(a), name, size, result['raw_equal_bytes'], result['non_relocation_bytes'])
    u = unwind(obj, fn, t, index[a])
    if not (u['target_cfi'] == u['object_cfi']):
        raise AssertionError()
    if not (u['object_lsda'] == u['target_lsda'] and len(u['object_lsda']) == 96):
        raise AssertionError()
    print(u)
    with Path('artifacts/node/115/hl-node').open('rb') as file:
        elf = v.ELFFile(file)
        sec = elf.get_section_by_name('.text')
        text, base = sec.data(), sec['sh_addr']
        slot = pair['RESUME']+6+v.i32(t.read(pair['RESUME'], 6), 2)
        r, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == slot]
        if not (r['r_info_type'] == 7 and r['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume'):
            raise AssertionError()
    sites = guard['incoming'](text, base, a, frames)
    if not ([(s['caller'], s['site'], s['opcode']) for s in sites] == [(ENTRY, 0x2dbc374, 'call')]):
        raise AssertionError()
    peers = guard['twins'](text, base, code, rels, frames)
    if not ([x['start'] for x in peers] == [a, 0x5168770] and peers[0]['slots'] == EDGES):
        raise AssertionError()
    print(sites, [hex(x['start']) for x in peers])
    refs, bindings = [], {}
    for (x, k, s, add), dest in zip(reloc, EDGES, strict=True):
        label = s.name or obj.sections[s['st_shndx']].name
        if not (add == -4 and ROLES[dest] in label and bindings.setdefault(label, dest) == dest):
            raise AssertionError()
        if not (guard['rel32'](raw, a, x) == dest):
            raise AssertionError()
        helper = None
        resolved = dest
        if dest in GOT:
            if not (k == 9 and raw[x-2:x] == bytes.fromhex('ff15')):
                raise AssertionError()
            resolved = t.rel[dest]
            if not (resolved == GOT[dest] and resolved in index):
                raise AssertionError()
        else:
            if not (k == 4 and raw[x-1] == 0xe8):
                raise AssertionError()
            if dest != pair['RESUME']:
                owner, child = dual['resolve'](objs, obj, label)
                if dest in (COLLECT, BULK):
                    if not (len(child[1]) == {COLLECT: 1182, BULK: 2807}[dest] != t.fde[dest]-dest):
                        raise AssertionError()
                    helper = dict(length=len(child[1]), body=child[1].hex(), relocations=fields(child))
                else:
                    helper = dual['measure'](t, child, dest)
                    if not (helper['comparison']['relocation_qualified']):
                        raise AssertionError()
        refs.append(dict(destination=dest, resolved=resolved, symbol=label, helper=helper))
        print(hex(x), k, hex(dest), hex(resolved), label)
    spans = list(zip([0]+[x+4 for x, *_ in reloc], [x for x, *_ in reloc]+[size]))

    def accepts(b):
        return len(b) == size and all(b[l:h] == code[l:h] for l, h in spans) and all(
            guard['rel32'](b, a, x) == d for (x, *_), d in zip(reloc, EDGES, strict=True))

    if not (accepts(raw)):
        raise AssertionError()
    if not (not any(accepts(b) for b in [raw[:-1], raw+b'\0', t.read(a-1, size), t.read(a+1, size)])):
        raise AssertionError()
    for i in range(size*8):
        bad = bytearray(raw)
        bad[i//8] ^= 1 << (i%8)
        if not (not accepts(bad)):
            raise AssertionError()
    for x, *_ in reloc:
        bad = bytearray(raw)
        bad[x] ^= 1
        if not (v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)):
            raise AssertionError()
    print('rejected shifts and length +/-1, bit mutations', size*8, 'redirects', len(rels))
    controls = {}
    for mode in ('control', 'peer'):
        group, shas = load(root/mode)
        _, alt = select(group)
        if mode == 'control':
            if not (len(alt[1]) == 635):
                raise AssertionError()
        else:
            if not (alt[1] == code and fields(alt) == rels):
                raise AssertionError()
        print(mode, len(alt[1]), v.sha(alt[1]))
        controls[mode] = dict(objects=shas, body=alt[1].hex(), relocations=fields(alt))
    rec = dict(start=a, end=a+size, frame=index[a], symbol=name, callers=sites, source_offset=0,
               source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), comparison=result,
               relocations=rels, references=refs, peers=peers, unwind=u)
    doc = dict(target_sha256=v.SHA, objects=hashes, records=[rec], adjacent=adjacent, controls=controls)
    for filename, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', code)]:
        if '--write' in sys.argv:
            (PACKET/filename).write_bytes(data)
        if not ((PACKET/filename).read_bytes() == data):
            raise AssertionError()
        print(filename, v.sha(data))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
