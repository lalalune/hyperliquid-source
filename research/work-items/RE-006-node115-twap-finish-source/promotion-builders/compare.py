"""Replay the shared collector before testing both BTreeMap builders."""
import runpy
import sys
from hashlib import sha256
from pathlib import Path

root = Path(sys.argv[1])
c = runpy.run_path(str(Path(__file__).resolve().parent.parent / 'tree-promotion/check.py'))
print('Builders')
a, b, control = [c['extract'](root / d, 'BTreeMap') for d in ('a', 'b', 'negative')]
assert a == b
section, code, relocs = a
assert len(code) == len(control[1]) == 408 and len(relocs) == 9
print(section, sha256(code).hexdigest(), code.hex())
print('control source', sha256((root / 'control/tree.rs').read_bytes()).hexdigest())
print(control[0], control[1].hex())
delta = [(i, u, v) for i, (u, v) in enumerate(zip(code, control[1])) if u != v]
print('control changes', delta)
assert delta == [(0xa3, 3, 4)]
assert [r[:2] for r in relocs] == [r[:2] for r in control[2]]
for base, bulk, slot, sort in [(0x516eb70, 0x4cb5ea0, 0x64e58c8, 0x4f36890),
                               (0x515c7b0, 0x4cac700, 0x64e54a8, 0x4f40b40)]:
    got = {'_rjem_malloc': (0x64df480, 0x6355830),
           '_rjem_sdallocx': (0x64df4a0, 0x635de30),
           'handle_alloc_error': (0x64df490, 0x141e251),
           'driftsort_main': (slot, sort)}
    direct = {'bulk_push': bulk, 'insertion_sort_shift_left': 0x53e8330,
              c['sec'].removeprefix('.text.'): c['base'], '_Unwind_Resume': 0x63f0a50}
    for name, (address, target) in got.items():
        row, = [s for s in c['dynamic'] if s.startswith(f'{address:016x} ')]
        assert 'R_X86_64_RELATIVE' in row and int(row.split()[-1], 16) == target
        print(row)
    for name, va in [('bulk_push', bulk), ('insertion_sort_shift_left', 0x53e8330),
                     *((k, v[1]) for k, v in got.items())]:
        w, = [w for w in c['windows'] if w['start'] == va and name in w['label']]
        body = c['data'][va-4096:w['end']-4096]
        assert sha256(body).hexdigest() == w['target_body_sha256']
        print(hex(va), w['id'], w['target_body_sha256'])
    edges = {}
    for addr, kind, val in relocs:
        off = int(addr, 16)
        assert val.endswith('-0x0000000000000004') and code[off:off+4] == bytes(4)
        if kind == 'R_X86_64_PLT32':
            dest, = [v for k, v in direct.items() if k in val]
            assert code[off-1] == 0xe8
        else:
            assert kind == 'R_X86_64_GOTPCREL' and code[off-2:off] == b'\xff\x15'
            dest, = [v[0] for k, v in got.items() if k in val]
        print(hex(base+off), kind, val, hex(dest))
        edges[off] = dest
    assert len(edges) == 9
    expected = c['body'](base, len(code))
    placed = c['place'](base, edges, code)
    print('raw differences', sum(x != y for x, y in zip(code, expected)), 'placed', placed.hex())
    assert expected == placed
    assert sum(i.size for i in c['md'].disasm(placed, base)) == len(code)
    assert c['place'](base, edges, control[1]) != expected
    for j in range(len(code)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != expected
    for off, dest in edges.items():
        assert c['place'](base, {**edges, off: dest+1}, code) != expected
    print('408 exact bytes, 408 byte mutations, 9 destination shifts and three-state control rejected')
