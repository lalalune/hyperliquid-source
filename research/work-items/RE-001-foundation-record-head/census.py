"""RE-001 #3906. Test list/tree branch ordering at the record's last drop."""
import json
from pathlib import Path
import runpy
import subprocess
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
prior = runpy.run_path(str(PACKET.parent / 'RE-001-foundation-map-promotion/census.py'))
v, guard = prior['v'], prior['guard']
load, fields = prior['load'], prior['fields']
WINDOW_PREFIX = 'node115-record-head-'
START, SIZE, FREE, NEXT = 0x2315db0, 203, 0x64df4a0, 0x244be40
CASES = {START: SIZE}


def build_delta(records, bodies_sha, census_sha):
    for digest in (bodies_sha, census_sha):
        assert isinstance(digest, str) and len(digest) == 64 and all(c in '0123456789abcdef' for c in digest), 'bad evidence hash'
    r, = records
    code, evidence = [str(PACKET / f) for f in ('bodies.bin', 'census.json')]
    assert r['comparison']['relocation_qualified'] and (r['start'], r['end']) == (START, START+SIZE)
    row = dict(id=WINDOW_PREFIX + format(START, 'x'),
               label='core drop_in_place of vector and list/set owner (0x2315db0)',
               component='foundation', dependency='rust-core', target='node115', start=START,
               end=START+SIZE, target_body_sha256=r['target_body_sha256'], evidence=evidence,
               source=dict(path=code, encoding='binary', offset=0, length=SIZE,
                           body_sha256=r['source_body_sha256']),
               source_kind='rustc 1.95.0 sysroot-crate rebuild',
               boundary_basis='Full #115 .text FDE and post-ThinLTO STT_FUNC, CFI checked, no LSDA',
               relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[row], evidence_sha256={code: bodies_sha, evidence: census_sha})


def select(objects):
    (obj, fn), = [(o, f) for o in objects for f in o.funcs
                  if 'drop_in_placeNt' in f[0] and '4Head' in f[0]]
    assert len(fn[1]) == SIZE and fn[4] == 0 and obj.bytes(fn[3]) == fn[1]
    return obj, fn


def main(root):
    assert __debug__ and not (root/'a').samefile(root/'b')
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA == guard['DIGEST']
    print('RE-001 #3906 node #115', v.SHA)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print('Python', sys.version.split()[0], 'pyelftools', v.elftools.__version__,
          'capstone', guard['capstone'].__version__)
    objects, hashes = load(root/'a')
    assert len(objects) == 3 and load(root/'b')[1] == hashes
    print('equal objects', hashes)
    obj, fn = select(objects)
    name, code, reloc, section, _ = fn
    raw, rels = t.read(START, SIZE), fields(fn)
    frames = v.eh_frame_records(t.raw)[1]
    frame, = [f for f in frames if f['start'] == START]
    assert START+SIZE == t.fde[START] == frame['end'] and frame['lsda'] is None
    eh, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    refs = obj.relocs[eh]
    p, = [x-8 for x, (k, sym, add) in refs.items()
          if sym['st_shndx'] == section and k == 2 and add == 0]
    b, q = obj.bytes(eh), frame['fde']
    fixed = b[p+12:p+4+v.i32(b, p)]
    assert p+17 not in refs and fixed == t.raw[q+12:q+4+v.i32(t.raw, q)]
    assert fixed[:5] == SIZE.to_bytes(4, 'little') + bytes(1)
    unwind = dict(object_cfi=fixed[5:].hex(), target_cfi=fixed[5:].hex(), object_lsda='', target_lsda='')
    print('frame', frame, unwind)
    with Path('artifacts/node/115/hl-node').open('rb') as file:
        sec = v.ELFFile(file).get_section_by_name('.text')
        text, base = sec.data(), sec['sh_addr']
    sites = guard['incoming'](text, base, START, frames)
    assert [(s['caller'], s['site'], s['opcode']) for s in sites] == [
        (0x230eae0, 0x230eb3c, 'jmp'), (0x230eae0, 0x230eb89, 'call')]
    twins = guard['twins'](text, base, code, rels, frames)
    assert [(r['start'], r['slots']) for r in twins] == [(START, [FREE, FREE, NEXT])]
    stats = v.compare(code, raw, rels)
    assert stats['relocation_qualified']
    print(hex(START), SIZE, 'raw', stats['raw_equal_bytes'], 'incoming', sites)
    references = []
    for (x, k, sym, add), (off, kind, op, dest) in zip(reloc, [
            (0x1e, 9, 'ff15', FREE), (0x47, 9, 'ff25', FREE), (0xb7, 4, 'e8', NEXT)], strict=True):
        assert (x, k, add) == (off, kind, -4)
        assert raw[:x].endswith(bytes.fromhex(op)) and guard['rel32'](raw, START, x) == dest
        label = sym.name or obj.sections[sym['st_shndx']].name
        helper = []
        if dest == FREE:
            assert label == 'sdallocx' and t.rel[dest] == 0x635de30
            resolved = t.rel[dest]
        else:
            assert 'dying_next' in label
            resolved = dest
            helper = prior['maps']['child'](t, objects, label, dest)
            assert len(helper) == 1 and helper[0][-1] and helper[0][1:3] == (938, 938)
        assert resolved in t.fde
        references.append(dict(destination=dest, resolved=resolved, symbol=label, helpers=helper))
        print(hex(x), k, hex(dest), hex(resolved), helper)

    def accepts(buf):
        return (len(buf) == SIZE and v.compare(code, buf, rels)['relocation_qualified']
                and all(guard['rel32'](buf, START, x) == r['destination']
                        for (x, *_), r in zip(reloc, references, strict=True)))

    assert accepts(raw)
    assert not any(accepts(b) for b in [raw[:-1], raw+bytes(1), t.read(START-1, SIZE), t.read(START+1, SIZE)])
    for i in range(SIZE*8):
        bad = bytearray(raw)
        bad[i//8] ^= 1 << (i%8)
        assert not accepts(bytes(bad))
    print('rejected shifts and length +/-1, bit mutations', SIZE*8)
    controls = {}
    for mode, pos, count in [('order', 0x88, 126), ('partition', 0x81, 116)]:
        alt, obj_hashes = load(root/mode)
        _, other = select(alt)
        assert other[0] == name and other[2][1][0] == pos
        mask = {x+i for x, *_ in other[2] for i in range(4)}
        diff = [i for i in range(SIZE) if i not in mask and other[1][i] != raw[i]]
        assert len(diff) == count and not v.compare(other[1], raw, fields(other))['relocation_qualified']
        peers = guard['twins'](text, base, other[1], fields(other), frames)
        if mode == 'partition':
            assert {0x24b6d00, 0x2784530} <= {p['start'] for p in peers if p['slots'] == [FREE, FREE, NEXT]}
        print(mode, len(diff), 'differences, second free field', hex(pos))
        controls[mode] = dict(objects=obj_hashes, code=other[1].hex(), differences=diff,
                              relocations=fields(other), peers=peers)
    row = dict(start=START, end=START+SIZE, frame=frame, symbol=name, callers=sites,
               source_body_sha256=v.sha(code), target_body_sha256=v.sha(raw), source_offset=0,
               comparison=stats, relocations=rels, references=references, peers=twins, unwind=unwind)
    report = dict(target_sha256=v.SHA, objects=hashes, records=[row], controls=controls)
    for filename, data in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', code)]:
        if '--write' in sys.argv:
            (PACKET/filename).write_bytes(data)
        assert (PACKET/filename).read_bytes() == data
        print(filename, v.sha(data))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
