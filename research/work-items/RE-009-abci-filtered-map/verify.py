"""RE-009 #3923. Constructor and deduplication for owned 136-byte rows."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'replay_map', 'research/work-items/RE-009-abci-replay-map/verify.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOT, DEDUP = 0x4da8f20, 0x5b2d9c0
fold = probe.fold
# Use the existing replay compiler and operand checks with this specialization.
probe.HERE = HERE
probe.ROOT = ROOT
probe.EDGES = {
    ROOT: [0x5b34100, DEDUP, 0x5161b10, 0x5805d70, 0x53e9fc0, 0x64eb2b8,
           0x4ded5a0, 0x63f0a50, 0x64df4c0, 0x4deb3c0, 0x63f0a50],
    DEDUP: [0x64df4a0, 0x64df4a0, 0x64df508, 0x64df4a0, 0x64df4a0],
    0x5161b10: [0x5ad9ef0, 0x64df480, 0x4d00af0, 0x64df4a0, 0x53e9fc0,
                0x64df490, 0x64ebb58, 0x51b49f0, 0x63f0a50],
    0x5805d70: [0x64df508, 0x64df508, 0x64df568, 0x64df588, 0x64df498,
                0x64df4a0, 0x57bdc30, 0x63f0a50],
    0x53e9fc0: [0x64df508, 0x64dfb50, 0x64dfb50],
    0x4f3d2b0: [0x64df498, 0x64df480, 0x4f98ec0, 0x64df4a0, 0x64df498,
                0x4f2e2a0, 0x63f0a50],
    0x4ded5a0: [0x585ba80, 0x64df4a0, 0x64df4a0, 0x63f0a50],
}
probe.DIRECT = {
    0x5b34100: '7project', DEDUP: '8dedup_by', 0x5161b10: 'btree..map..BTreeMap',
    0x5805d70: '9shrink_to', 0x53e9fc0: 'insertion_sort_shift_left',
    0x4ded5a0: 'drop_in_place', 0x4deb3c0: 'drop_in_place', 0x63f0a50: '_Unwind_Resume',
    0x5ad9ef0: 'SpecFromIter', 0x4d00af0: 'btree6append', 0x51b49f0: 'drop_in_place',
    0x57bdc30: 'vec_deque', 0x4f98ec0: 'drift4sort', 0x4f2e2a0: 'drop_in_place',
    0x585ba80: 'VecDeque',
}
probe.GOT.update({0x64eb2b8: (0x4f3d2b0, 'driftsort_main'),
                  0x64ebb58: (0x4f455d0, 'driftsort_main'),
                  0x64df4c0: (0x1680cab, 'panic_in_cleanup')})


def xrefs(t):
    result = []
    for caller, sites in [
            (0x50fc360, [(0x50fc532, 0x5b330e0), (0x50fccd1, ROOT)]),
            (0x50fd0e0, [(0x50fd2a6, 0x5b32f80), (0x50fda41, ROOT)]),
            (0x50fde50, [(0x50fdff5, 0x5b32e20), (0x50fe791, ROOT)]),
            (0x50feba0, [(0x50fecd5, ROOT), (0x50fed9e, ROOT)]),
            (0x5b34100, [(0x5b341b1, 0x5b399f0)]),
            (0x5b399f0, [(0x5b39b12, 0x4d53a50)])]:
        edges = probe.decoded(t, caller)
        for site, va in sites:
            inst, dest = edges[site+1-caller]
            require(dest == va and inst.address == site and inst.mnemonic == 'call', 'edge')
            result.append(dict(caller=hex(caller), length=len(t.body(caller)),
                               site=hex(site), raw=inst.bytes.hex(), target=hex(dest)))
    return result


def replay(t, tmp, deps):
    from elftools.elf.elffile import ELFFile
    from io import BytesIO
    elf = ELFFile(BytesIO(t.data))
    names = elf.get_section_by_name('.dynsym')
    slots = {r['r_offset']: names.get_symbol(r['r_info_sym']).name
             for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 6 and r['r_offset'] in probe.LIBC}
    require(slots == probe.LIBC and probe.imports(t)[0x63f0a50] == '_Unwind_Resume', 'imports')
    callers = xrefs(t)
    base = (HERE/'base.rs').read_text()
    image = unwind.Image(t.data)
    def build(name):
        return probe.measure(t, image, probe.build(tmp/name, deps, base))
    bodies, rows = build('first')
    require((bodies, rows) == build('repeat'), 'repeat')
    for row in rows:
        a = row['start']
        size = row['end'] - a
        c = row['comparison']
        print(hex(a), size, 'raw', c['raw_equal_bytes'], 'outside',
              c['equal_non_relocation_bytes'], 'fields', len(row['bindings']),
              'unwind', row['unwind'])
        if a not in (ROOT, DEDUP):
            continue
        start = row['source_offset']
        code = bodies[start:start+size]
        rel = row['relocations']
        hits = [b for b,f in t.fdes.items() if f['end']-b == size
                and compare(code, t.body(b), rel)['relocation_qualified']]
        print('hits', list(map(hex, hits)))
        require(hits == [a], 'extent')
        row['hits'] = hits
        native = t.body(a)
        fields = probe.decoded(t, a)
        mask = {p+i for p in fields for i in range(4)}
        for p in range(size):
            bad = bytearray(native)
            bad[p] ^= 1
            require(compare(code, bad, rel)['relocation_qualified'] == (p in mask), 'mutation')
            if p in mask:
                off, = [q for q in fields if q <= p < q+4]
                changed = probe.operands(t.disassemble(a, bad), a, a+size)
                require(changed[off][1] != fields[off][1], 'operand')
        print(size-len(mask), 'non-field mutations and', len(mask), 'changed targets rejected')
    controls = []
    for name, variant in [('cutoff63', base.replace('> 64', '> 63')),
                          ('first_wins', base.replace('std::mem::swap(later, earlier);', ''))]:
        require(variant != base, name)
        u, funcs = probe.build(tmp/name, deps, variant)
        root_match = probe.prior.qualifies(u[2], t.body(ROOT), u[3])
        _, _, _, symbol, *_ = next(f for f in u[3] if '8dedup_by' in f[3])
        child = funcs[symbol.removeprefix('.text.')]
        child_match = probe.prior.qualifies(child[2], t.body(DEDUP), child[3])
        print(name, 'constructor', len(u[2]), root_match, 'dedup', len(child[2]), child_match)
        require((root_match, child_match) == (name == 'first_wins', name == 'cutoff63'), name)
        controls.append(dict(name=name, root_match=root_match, child_match=child_match,
                             candidates=[dict(raw=x[2].hex(), relocations=probe.prior.rows(x[3]))
                                         for x in (u,child)]))
    return bodies, dict(target_sha256=SHA, callers=callers, records=rows, controls=controls,
                        sources={p: sha((HERE/p).read_bytes()) for p in ['base.rs', 'run.rs']})

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = Target()
    require(sha(target.data) == SHA, 'target')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc', '+1.95.0', '-Vv'], check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        bodies, report = replay(target, tmp, (args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin', bodies),
                      ('census.json', (json.dumps(report, indent=2, default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name, sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
