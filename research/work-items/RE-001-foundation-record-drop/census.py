"""RE-001 #3906. Compare the shared row cleanup in three collection paths."""
from pathlib import Path
import json
import struct
import runpy
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
prior = runpy.run_path(str(PACKET.parent / 'RE-001-foundation-map-promotion/census.py'))
v, guard, maps = prior['v'], prior['guard'], prior['maps']
fields, load, unwind = prior['fields'], prior['load'], prior['unwind']
WINDOW_PREFIX = 'node115-record-drop-'
CASES = {
    0x230eae0: (206, 'vector', [(0x2313020, 0x2313050), (0x2313020, 0x23130b0),
                              (0x243a7b0, 0x243a7e0), (0x243a7b0, 0x243a840)]),
    0x24b4d50: (206, 'deque', [(0x24ae430, 0x24ae450), (0x24ae430, 0x24ae47f),
                             (0x24b98a0, 0x24b99a7), (0x2501670, 0x25016e0),
                             (0x2501670, 0x2501700), (0x2501670, 0x250172f),
                             (0x2501670, 0x2501760)]),
    0x2781e60: (206, 'iterator', [(0x2825260, 0x28252a0), (0x2825260, 0x28252ef)]),
}
RESUME, PANIC, QUEUE, COUNTER = 0x63f0a50, 0x64df4c0, 0x64e4cb0, 0x64e4ca8
GOT = {PANIC: 0x1680cab, QUEUE: 0x5a8b950, COUNTER: 0x5a8c0f0}
CHILDREN = {0x230eae0: (0x22fa5f0, 0x2315db0), 0x24b4d50: (0x24aa600, 0x24b6d00),
            0x2781e60: (0x2775670, 0x2784530)}
EDGES = {a: [0x2cdb600, QUEUE, COUNTER, tail, head, QUEUE, COUNTER, tail, head,
             RESUME, PANIC, PANIC, PANIC, PANIC] for a, (tail, head) in CHILDREN.items()}
ROLES = ['2Tx', '5Queue', '9AtomicU64', '4Tail', '4Head', '5Queue', '9AtomicU64',
         '4Tail', '4Head', '_Unwind_Resume'] + ['panic_in_cleanup'] * 4


def select(objects):
    (obj, fn), = [(o, f) for o in objects for f in o.funcs
                  if 'drop_in_placeTy' in f[0] and '6Record' in f[0]]
    return obj, fn


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        if not (row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'core drop_in_place of 176-byte row, {label} path ({a:#x})',
            component='foundation', dependency='rust-core', target='node115', start=a, end=a+n,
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
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print('Python', sys.version.split()[0], 'pyelftools', v.elftools.__version__,
          'capstone', guard['capstone'].__version__)
    objects, hashes = load(root/'a')
    if not (load(root/'b')[1] == hashes):
        raise AssertionError()
    print('equal objects', hashes)
    frames = v.eh_frame_records(t.raw)[1]
    index = {f['start']: f for f in frames}
    with Path('artifacts/node/115/hl-node').open('rb') as file:
        elf = v.ELFFile(file)
        sec = elf.get_section_by_name('.text')
        text, base = sec.data(), sec['sh_addr']
        slot = RESUME+6+v.i32(t.read(RESUME, 6), 2)
        r, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == slot]
        if not (r['r_info_type'] == 7 and r['r_addend'] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == '_Unwind_Resume'):
            raise AssertionError()
        print('unwind import', hex(slot))
    controls, control_hashes = load(root/'control')
    obj, fn = select(objects)
    _, ctl = select(controls)
    blob = fn[1]
    if not (ctl[0] == fn[0] and len(ctl[1]) == 200 and ctl[1] == blob[:200]):
        raise AssertionError()
    if not (fields(ctl) == fields(fn)[:-1]):
        raise AssertionError()
    negative = dict(length=len(ctl[1]), body=ctl[1].hex(), relocations=fields(ctl))
    print('flat record', len(ctl[1]), 'bytes, missing last panic_in_cleanup')
    records = []
    for a, (size, method, callers) in CASES.items():
        name, code, reloc, _, _ = fn
        frame = index[a]
        if not (len(code) == size and a+size == t.fde[a] == frame['end']):
            raise AssertionError()
        raw, rels = t.read(a, size), fields(fn)
        stats = v.compare(code, raw, rels)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        sites = guard['incoming'](text, base, a, frames)
        if not ([(s['caller'], s['site']) for s in sites] == callers):
            raise AssertionError()
        if not (all(s['opcode'] == 'call' for s in sites)):
            raise AssertionError()
        print(hex(a), size, method, 'raw', stats['raw_equal_bytes'], 'calls', sites)
        tables = unwind(obj, fn, t, frame)
        if not (tables['object_lsda'] == tables['target_lsda'] and len(tables['object_lsda']) == 120):
            raise AssertionError()
        if not (tables['object_cfi'] == tables['target_cfi'] + '00000000'):
            raise AssertionError()
        print('unwind', tables)
        edges = EDGES[a]
        twins = guard['twins'](text, base, code, rels, frames)
        if not ({r['start']: r['slots'] for r in twins} == EDGES):
            raise AssertionError()
        refs, bindings = [], {}
        tail, head = CHILDREN[a]
        for child, length, off, edge in [(tail, 270, 0x29, 0x2ccf910), (head, 203, 0xb6, 0x244be40)]:
            if not (t.fde[child] == child+length):
                raise AssertionError()
            site = child+off
            if not (t.read(site, 1) == bytes([0xe8]) and site+5+v.i32(t.read(site, 5), 1) == edge):
                raise AssertionError()
            print('nested', hex(site), hex(edge))
        for (x, k, s, add), dest, role in zip(reloc, edges, ROLES, strict=True):
            label = s.name or obj.sections[s['st_shndx']].name
            if not (add == -4 and role in label):
                raise AssertionError()
            if not (bindings.setdefault(label, dest) == dest):
                raise AssertionError()
            resolved = dest
            if dest in GOT:
                if not (k == 9 and raw[x-2:x] == bytes.fromhex('ff15')):
                    raise AssertionError()
                resolved = t.rel[dest]
                if not (resolved == GOT[dest] and resolved in index):
                    raise AssertionError()
            else:
                if not (k == 4 and raw[x-1] == (0xe9 if x == 0x5d else 0xe8)):
                    raise AssertionError()
                if dest != RESUME:
                    if not (dest in index and '4Drop4drop' in label):
                        raise AssertionError()
            refs.append(dict(destination=dest, resolved=resolved, symbol=label))
            print(hex(x), k, hex(dest), hex(resolved), role)
        spans = list(zip([0]+[x+4 for x, *_ in reloc], [x for x, *_ in reloc]+[size]))

        def accepts(b):
            return len(b) == size and all(b[l:h] == code[l:h] for l, h in spans) and all(
                guard['rel32'](b, a, x) == d for (x, *_), d in zip(reloc, edges, strict=True))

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
        for peer in twins:
            if peer['start'] == a:
                continue
            changed = []
            for (x, *_), dest, other in zip(reloc, edges, peer['slots'], strict=True):
                if dest == other:
                    continue
                bad = bytearray(raw)
                struct.pack_into('<i', bad, x, other-a-x-4)
                if not (v.compare(code, bad, rels)['relocation_qualified'] and not accepts(bad)):
                    raise AssertionError()
                changed.append(x)
            if not (changed == [0x4a, 0x5d, 0xa2, 0xaa]):
                raise AssertionError()
            print('rejected peer', hex(peer['start']), changed)
        records.append(dict(start=a, end=a+size, frame=frame, symbol=name, callers=sites,
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=0,
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables,
            nested_calls=[(tail+0x29, 0x2ccf910), (head+0xb6, 0x244be40)]))
    if not (len({r['target_body_sha256'] for r in records}) == 3):
        raise AssertionError()
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, control=negative,
                  control_objects=control_hashes)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
