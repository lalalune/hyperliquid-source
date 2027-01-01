"""RE-001 #3906. Deque collection and separate cleanup comparisons for three row widths."""
from pathlib import Path
import json
import runpy
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
prior = runpy.run_path('research/work-items/RE-001-foundation-deque-collect/census.py')
v, guard, maps = prior['v'], prior['guard'], prior['maps']
fields, load, unwind, select = (prior[k] for k in ('fields', 'load', 'unwind', 'select'))
FREE, COPY, GOT, PANIC, RESUME = (prior[k] for k in ('FREE', 'COPY', 'GOT', 'PANIC', 'RESUME'))
WINDOW_PREFIX = 'node115-wide-collect-'
# Length, row stride, deque drop, vector drop, promotion.
CASES = {
    0x2359320: (993, 224, 0x24fc7a0, 0x2301170, 0x23ad0f0),
    0x235d330: (1289, 120, 0x24f9a60, 0x22f9da0, 0x23a6b40),
    0x23650a0: (1227, 112, 0x24fee80, 0x2300d00, 0x23afcc0),
    0x23740b0: (993, 224, 0x24fc7a0, 0x2301170, 0x23a1720),
}
# Helper body, layout probe, symbol role, ordered destinations.
HELPERS = {
    0x24fc7a0: ('Value', '8VecDeque', [FREE]*3),
    0x2301170: ('Value', 'drop_in_placeI', [FREE]*2),
    0x24f9a60: ('Annotation', '8VecDeque', [0x24b6040]*2),
    0x22f9da0: ('Annotation', 'drop_in_placeI', [0x230ac20, FREE]),
    0x24b6040: ('Annotation', 'drop_in_placeT', [FREE]*5),
    0x230ac20: ('Elements', 'drop_in_placeN', [FREE]*5),
    0x24fee80: ('E104', '8VecDeque', [0x24aaf80]*2),
    0x2300d00: ('E104', 'drop_in_placeI', [0x2327d60, FREE]),
    0x24aaf80: ('E104', 'drop_in_placeT', [FREE]*5),
    0x2327d60: ('E104', '4Drop4drop', [FREE]),
}


def check_helpers(t, probes):
    checks = {}
    for a, (tag, role, edges) in HELPERS.items():
        raw = t.read(a, t.fde[a] - a)
        model = 'Annotation' if tag == 'Elements' else tag
        matches = []
        for obj in probes[tag]:
            for fn in obj.funcs:
                name, code, rel, _, _ = fn
                if len(raw) != len(code) or model not in name or role not in name:
                    continue
                stats = v.compare(code, raw, fields(fn))
                if not stats['relocation_qualified']:
                    continue
                labels = []
                for (x, k, s, add), dest in zip(rel, edges, strict=True):
                    assert add == -4 and guard['rel32'](raw, a, x) == dest
                    label = s.name or obj.sections[s['st_shndx']].name
                    if dest == FREE:
                        assert label == 'sdallocx' and k == 9 and t.rel[dest] == GOT[FREE]
                    else:
                        assert k == 4 and raw[x-1] == 0xe8
                        assert HELPERS[dest][1] in label and model in label
                    labels.append(label)
                matches.append(dict(symbol=name, source=code.hex(), comparison=stats,
                                    relocations=fields(fn), labels=labels))
        assert matches and len({m['source'] for m in matches}) == 1
        checks[hex(a)] = dict(model=tag, destinations=edges, matches=matches,
                              raw_sha256=v.sha(raw))
        print('secondary', hex(a), tag, len(raw), 'symbols', len(matches),
              'operands', [hex(d) for d in edges])
    return checks


def build_delta(records, bodies_sha, census_sha):
    _spans=sorted((r.get('source_offset',0),r.get('source_offset',0)+CASES[a][0]) for a,r in zip(CASES,records))
    if any(_spans[i][0] < _spans[i-1][1] for i in range(1,len(_spans))):
        raise ValueError('overlapping source ranges')
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    windows = []
    for i, (a, row) in enumerate(zip(CASES, records, strict=True)):
        n, stride = CASES[a][:2]
        assert row['comparison']['relocation_qualified'] and (row['start'], row['end']) == (a, a+n)
        windows.append(dict(id=WINDOW_PREFIX + format(a, 'x'),
            label=f'alloc Vec::from_iter of VecDeque::IntoIter, {stride}-byte layout witness ({a:#x})',
            component='foundation', dependency='rust-alloc', target='node115', start=a, end=a+n,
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
    hashes, offsets = {}, {}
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
        r, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == COPY]
        assert r['r_info_type'] == 6 and r['r_addend'] == 0
        assert elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == 'memcpy'
        print('memcpy import', hex(COPY))
    probes = {}
    for tag in ['112', '120', '224', 'Value', 'Annotation', 'Elements', 'E104']:
        probes[tag], hashes[tag] = load(root/'a'/tag)
        assert load(root/'b'/tag)[1] == hashes[tag]
        print('equal objects', tag, hashes[tag])
    secondary = check_helpers(t, probes)
    records, blob = [], b''
    for a, (size, stride, drop, vec, caller) in CASES.items():
        objects = probes[str(stride)]
        bindings = {}
        callers = [(caller, caller+44)]
        obj, fn = select(objects)
        name, code, reloc, _, _ = fn
        frame = index[a]
        assert len(code) == size and a+size == t.fde[a] == frame['end']
        raw, rels = t.read(a, size), fields(fn)
        stats = v.compare(code, raw, rels)
        assert stats['relocation_qualified']
        sites = guard['incoming'](text, base, a, frames)
        assert [(s['caller'], s['site']) for s in sites] == callers
        assert all(s['opcode'] == 'call' for s in sites)
        print(hex(a), size, 'stride', stride, 'raw', stats['raw_equal_bytes'], 'calls', sites)
        tables = unwind(obj, fn, t, frame)
        assert tables['object_lsda'] == tables['target_lsda']
        assert len(tables['object_lsda']) == (88 if stride == 224 else 80)
        print('unwind', tables)
        copies = 3 if stride == 224 else 0
        edges = [0x64df498, 0x64df480] + [COPY]*copies + [
            drop, FREE, FREE, vec, RESUME, drop, RESUME, FREE, RESUME, FREE, PANIC]
        roles = ['handle_error', 'malloc'] + ['memcpy']*copies + [
            '4Drop4drop', 'sdallocx', 'sdallocx', 'drop_in_place', '_Unwind_Resume',
            '4Drop4drop', '_Unwind_Resume', 'sdallocx', '_Unwind_Resume', 'sdallocx', 'panic_in_cleanup']
        twins = guard['twins'](text, base, code, rels, frames)
        assert [r['start'] for r in twins] == [b for b in CASES if CASES[b][1] == stride]
        assert all(r['slots'] == edges for r in twins)
        print('layout peers', [hex(twin['start']) for twin in twins])
        refs = []
        for (x, k, s, add), dest, role in zip(reloc, edges, roles, strict=True):
            label = s.name or obj.sections[s['st_shndx']].name
            assert role in label and add == -4 and k == (9 if dest in GOT else 4)
            if dest == COPY and x == 0x113:
                assert raw[x-3:x] == bytes.fromhex('4c8b25')  # mov r12, [rip+disp32]
            elif dest == COPY and x == 0x240:
                assert raw[x-3:x] == bytes.fromhex('4c8b3d')  # mov r15, [rip+disp32]
            else:
                assert raw[x-2:x] == b'\xff\x15' if k == 9 else raw[x-1] == 0xe8
            assert bindings.setdefault(label, dest) == dest
            resolved = 'memcpy' if dest == COPY else t.rel[dest] if k == 9 else dest
            assert resolved == GOT.get(dest, dest)
            assert resolved in index or resolved in (RESUME, 'memcpy')
            helpers = maps['child'](t, objects, label, resolved) if resolved in index else []
            if dest not in GOT and dest != RESUME:
                assert len(helpers) == 1
                assert not helpers[0][-1] and hex(dest) in secondary
            refs.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helpers))
            print(hex(x), k, hex(dest), hex(resolved) if isinstance(resolved, int) else resolved, role, helpers)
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
            source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=offsets.setdefault(code, len(blob)),
            comparison=stats, relocations=rels, references=refs, peers=twins, unwind=tables))
        if offsets[code] == len(blob):
            blob += code
    assert len(offsets) == 3 and len(blob) == 3509
    assert records[0]['source_offset'] == records[3]['source_offset']
    report = dict(target_sha256=v.SHA, objects=hashes, records=records, secondary=secondary)
    for name, b in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
