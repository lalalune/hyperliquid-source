"""RE-001 #3906. Compare the 168-byte payload destructor and inlined collection choice."""
from pathlib import Path
import json
import runpy
import subprocess
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
prior = runpy.run_path(str(PACKET.parent / 'RE-001-foundation-map-promotion/census.py'))
v, guard, maps = prior['v'], prior['guard'], prior['maps']
fields, load, unwind = prior['fields'], prior['load'], prior['unwind']
WINDOW_PREFIX = 'node115-tree-payload-'
CASES = {0x2437be0: (358, 'consuming map', [
    (0x2362530, 0x2362701), (0x2362530, 0x2362804), (0x2431ed0, 0x2431f11),
    (0x247b3b0, 0x247b441), (0x24808e0, 0x2480921), (0x2dc17f0, 0x2dc1c33)])}
RESUME, PANIC, QUEUE, COUNTER = 0x63f0a50, 0x64df4c0, 0x64e4cb0, 0x64e4ca8
FREE, STEP = 0x64df4a0, 0x244be40
GOT = {PANIC: 0x1680cab, QUEUE: 0x5a8b950, COUNTER: 0x5a8c0f0, FREE: 0x635de30}
CHILDREN = {0x2437be0: (0x2428dc0, 0x243af50)}
EDGES = {a: [0x2cdb600, QUEUE, COUNTER, tail, FREE, FREE, STEP, QUEUE, COUNTER, tail,
             head, RESUME, PANIC, PANIC, PANIC, PANIC] for a, (tail, head) in CHILDREN.items()}
ROLES = ['2Tx', '5Queue', '9AtomicU64', '4Tail', 'sdallocx', 'sdallocx', 'dying_next',
         '5Queue', '9AtomicU64', '4Tail', '4Head', '_Unwind_Resume'] + ['panic_in_cleanup'] * 4


def select(objects):
    (obj, fn), = [(o, f) for o in objects for f in o.funcs
                  if 'drop_in_placeNt' in f[0] and '6Record' in f[0]]
    return obj, fn


def build_delta(records, bodies_sha, census_sha):
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, label = CASES[a][:2]
        assert row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'core drop_in_place of 168-byte payload, {label} path ({a:#x})',
            component='foundation', dependency='rust-core', target='node115', start=a, end=a+n,
            target_body_sha256=row['target_body_sha256'], evidence=evidence,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=n,
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 sysroot-crate rebuild',
            boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI and LSDA checked',
            relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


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
    controls, control_hashes = load(root/'control')
    obj, fn = select(objects)
    _, ctl = select(controls)
    blob = fn[1]
    assert ctl[0] == fn[0] and len(blob) == len(ctl[1]) == 358 and fields(ctl) == fields(fn)
    changes = [(i, x, y) for i, (x, y) in enumerate(zip(blob, ctl[1], strict=True)) if x != y]
    assert changes == [(86, 5, 4), (178, 5, 4)]
    negative = dict(length=len(ctl[1]), body=ctl[1].hex(), relocations=fields(ctl), changes=changes)
    print('16-byte elements', changes)
    records = []
    for a, (size, method, callers) in CASES.items():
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
        assert tables['object_lsda'] == tables['target_lsda'] and len(tables['object_lsda']) == 136
        assert tables['object_cfi'] == tables['target_cfi']
        print('unwind', tables)
        edges = EDGES[a]
        twins = guard['twins'](text, base, code, rels, frames)
        assert {r['start']: r['slots'] for r in twins} == EDGES
        refs, bindings = [], {}
        tail, head = CHILDREN[a]
        for child, length, off, edge in [(tail, 270, 0x29, 0x2ccf910), (head, 203, 0xb6, 0x244be40)]:
            assert t.fde[child] == child+length
            site = child+off
            assert t.read(site, 1) == bytes([0xe8]) and site+5+v.i32(t.read(site, 5), 1) == edge
            print('nested', hex(site), hex(edge))
        for (x, k, s, add), dest, role in zip(reloc, edges, ROLES, strict=True):
            label = s.name or obj.sections[s['st_shndx']].name
            assert add == -4 and role in label
            assert bindings.setdefault(label, dest) == dest
            resolved = dest
            if dest in GOT:
                assert k == 9 and raw[x-2:x] == bytes.fromhex('ff25' if x == 0xc0 else 'ff15')
                resolved = t.rel[dest]
                assert resolved == GOT[dest] and resolved in index
            else:
                assert k == 4 and raw[x-1] == 0xe8
                if dest != RESUME:
                    assert dest in index
            helpers = []
            if dest not in GOT and dest != RESUME:
                helpers = maps['child'](t, objects, label, dest)
                (_, actual, expected, qualified), = helpers
                assert (actual, expected, qualified) == {
                    head: (203, 203, True), tail: (6, 270, False),
                    STEP: (958, 938, False), 0x2cdb600: (6, 581, False)}[dest]
                if dest == head:
                    nested, = [f for o in objects for f in o.funcs if f[0] == label.removeprefix('.text.')]
                    assert [(x, k, add, guard['rel32'](t.read(head, 203), head, x))
                            for x, k, _, add in nested[2]] == [
                                (30, 9, -4, FREE), (129, 9, -4, FREE), (183, 4, -4, STEP)]
                    assert nested[2][-1][2].name == reloc[6][2].name
            refs.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helpers))
            print(hex(x), k, hex(dest), hex(resolved), role)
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
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=0,
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables,
            nested_calls=[(tail+0x29, 0x2ccf910), (head+0xb6, 0x244be40)]))
    assert len(records) == 1
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, control=negative,
                  control_objects=control_hashes)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
