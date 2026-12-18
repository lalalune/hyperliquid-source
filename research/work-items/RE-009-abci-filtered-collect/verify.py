"""RE-009 #3923. Owned row collector over a parallel filtered map."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'lists', 'research/work-items/RE-009-abci-row-lists/verify.py')
lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lists)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = lists.base, lists.fold, lists.prior
ROOT = 0x5b34100
DIRECT = {
    0x5bbd780: 'FnOnce9call_once', 0x5b399f0: 'bridge_producer_consumer6helper',
    0x5963a10: 'do_reserve_and_handle', 0x567a320: 'linked_list..LinkedList',
    0x5b0fdd0: 'drop_in_place', 0x63f0a50: '_Unwind_Resume',
}
GOT = {
    0x64e4e70: (0x5bbc210, 'global_registry'),
    0x64df520: (0x1681da0, 'panic_const_add_overflow'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
}
TARGETS = [0x5bbd780, 0x64e4e70, 0x5b399f0, 0x64bcae8, 0x64df520, 0x64df4a0, 0x64df508,
           0x64df4a0, 0x5963a10, 0x567a320, 0x5963a10, 0x5b0fdd0, 0x567a320, 0x5b0fdd0,
           0x63f0a50, 0x567a320, 0x5b0fdd0, 0x63f0a50, 0x64df4c0]


def build(dst, deps, source):
    indexmap, = deps.glob('libindexmap-*.rlib')
    flags = fold.base.BASE
    original = flags.copy()
    flags.extend(['--extern', f'indexmap={indexmap}', '-Cllvm-args=-inline-threshold=300'])
    try:
        objs, fs = lists.build(dst, deps, source, 3)
    finally:
        flags[:] = original
    unit, = [u for name, u in fs.items() if 'FromParallelIterator' in name and len(u[2]) > 500]
    return objs, fs, unit


def measure(t, image, objs, fs, unit):
    code, fields = unit[2:]
    native = t.body(ROOT)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(code) == len(native) == 786 and result['relocation_qualified'], result)
    edges = base.edges(t, ROOT)
    require(sorted(edges) == [f[0] for f in fields], 'operand coverage')
    linked, links = bytearray(code), []
    for field, dest in zip(fields, TARGETS, strict=True):
        pos, kind, add, ref, *_ = field
        ins, va = edges[pos]
        require(va == dest and add == -4 and code[pos:pos+4] == bytes(4), ref)
        row = dict(offset=pos, instruction=hex(ins.address), target=hex(va),
                   raw=ins.bytes.hex(), symbol=base.parallel.stable(ref))
        if va in DIRECT or va in GOT:
            if va in DIRECT:
                require(kind == 4 and DIRECT[va] in ref, ref)
            else:
                dest, token = GOT[va]
                require(kind == 9 and token in ref and t.relative[va] == dest, ref)
                row['destination'] = hex(dest)
            require(ins.mnemonic == 'call', ref)
            if dest == 0x63f0a50:
                require(prior.imports(t)[dest] == ref, 'unwind import')
            elif dest != 0x635de30:
                child = fs[ref.removeprefix('.text.')]
                row.update(source_length=len(child[2]), target_length=len(t.body(dest)),
                           qualifies=prior.qualifies(child[2], t.body(dest), child[3]))
                if dest in (0x5963a10, 0x567a320, 0x5b0fdd0):
                    require(row['qualifies'], row)
        elif va == 0x64df508:
            require(kind == 9 and ins.mnemonic == 'call' and ref == 'memcpy', ref)
        else:
            require(kind == 2 and ins.mnemonic == 'lea' and va == 0x64bcae8, ref)
            bound = base.parallel.bind_constant(t, objs, unit, field, va)
            require(bound['location'].endswith('/core/src/iter/traits/accum.rs:204:1'), bound)
            row.update(bound, path_address=hex(t.relative[va]))
        links.append(row)
        struct.pack_into('<i', linked, pos, va-ROOT-pos-4)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(ROOT)
    require((src['personality'], dst['personality']) == ('rust_eh_personality', '0x5cad7b0'), 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], 'unwind')
    mask = {p+i for p in edges for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')
    corrupt = bytearray(native)
    struct.pack_into('<i', corrupt, 0xb2, 0x5b355d0-ROOT-0xb6)
    require(compare(code, corrupt, relocs)['relocation_qualified'] and linked != corrupt, 'swap')
    return dict(start=ROOT, end=ROOT+len(code), fde=t.fdes[ROOT], symbol=base.parallel.stable(unit[1]),
                source_offset=0, source_body_sha256=sha(code), target_body_sha256=sha(native),
                comparison=result, relocations=relocs, bindings=links, source_frame=src, target_frame=dst)


def replay(t, tmp, deps):
    source = (HERE/'collect.rs').read_text()
    image = unwind.Image(t.data)
    imports = subprocess.check_output(['readelf', '-Wr', 'artifacts/node/115/hl-node'], text=True)
    line, = [s.split() for s in imports.splitlines() if s.startswith('00000000064df508 ')]
    require(line[2] == 'R_X86_64_GLOB_DAT' and line[4] == 'memcpy@GLIBC_2.14', line)
    chain = []
    for a, pc, dest in [(0x50fc360, 0x50fccd1, 0x4da8f20), (0x4da8f20, 0x4da8f43, ROOT),
                        (ROOT, 0x5b341b1, 0x5b399f0), (0x5b399f0, 0x5b39b12, 0x4d53a50)]:
        ins, d = base.edges(t, a)[pc-a+1]
        require(ins.address == pc and ins.mnemonic == 'call' and d == dest, hex(pc))
        chain.append(dict(start=hex(a), length=len(t.body(a)), site=hex(pc),
                          raw=ins.bytes.hex(), dest=hex(d)))
    def run(name):
        args = build(tmp/name, deps, source)
        return args[-1][2], measure(t, image, *args)
    code, row = run('first')
    require((code, row) == run('repeat'), 'repeat')
    hits = [a for a, f in t.fdes.items() if f['end']-a == len(code)
            and compare(code, t.body(a), row['relocations'])['relocation_qualified']]
    require(hits == [ROOT], hits)
    r = row['comparison']
    print(hex(ROOT), 'unique hit, raw', r['raw_equal_bytes'], '/', len(code),
          'outside', r['equal_non_relocation_bytes'], 'fields', len(row['bindings']))
    print('CFI/LSDA equal, 786 mutations and alternate bridge rejected')
    for b in row['bindings']:
        print(hex(b['offset']), b['target'], b.get('qualifies', b.get('location', b['symbol'])))
    controls = []
    for name, variant in [
            ('slice', source.replace('&indexmap::IndexMap<Address, Value>', '&[(Address,Value,u64)]')
             .replace('v.par_iter().filter_map', 'v.par_iter().map(|e| (&e.0,&e.1)).filter_map')),
            ('wide', source.replace('Row(Address, Data)', 'Row(Address, Data, u64)')
             .replace('Row(*a, d)', 'Row(*a, d, 0)').replace('== 136', '== 144'))]:
        require(variant != source, name)
        _, _, bad = build(tmp/name, deps, variant)
        require(not prior.qualifies(bad[2], t.body(ROOT), bad[3]), name)
        rec = dict(name=name, length=len(bad[2]), sha256=sha(bad[2]))
        if name == 'slice':
            require(len(bad[2]) == len(code), name)
            mask = {p+i for p, *_ in bad[3] for i in range(4)}
            diff = [i for i, (x, y) in enumerate(zip(bad[2], t.body(ROOT))) if x != y and i not in mask]
            require(diff == [0x74, 0x79, 0xac, 0xae], diff)
            rec['outside_differences'] = diff
        print('rejected', rec)
        controls.append(rec)
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=[row],
                      chain=chain, hits=hits, controls=controls, memcpy=line)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
