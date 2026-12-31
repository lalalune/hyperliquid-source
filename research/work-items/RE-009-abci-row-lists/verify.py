"""RE-009 #3923. Address-row Rayon list specialization and reachable cleanup."""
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
    'collect', 'research/work-items/RE-009-abci-batch-collect/verify.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
fold, prior, edges = base.fold, base.prior, base.edges
# Caller, list wrapper, collector, driver, bridge
PATHS = [
    (0x50fde50, 0x5b32e20, 0x564bdc0, 0x5b3da10, 0x5b355d0),
    (0x50fd0e0, 0x5b32f80, 0x564bf70, 0x5b3dc90, 0x5b3a940),
    (0x50fc360, 0x5b330e0, 0x564b900, 0x5b3d790, 0x5b37760),
]
DROP = {
    0x562b200: ('linked_list..Node', 260, 'rust-core'),
    0x567a320: ('linked_list..LinkedList$LT$T$C$A$GT$$u20$as', 377, 'rust-alloc'),
    0x5b0da90: ('drop_in_place$LT$$u5b$run..Row', 197, 'rust-core'),
    0x5b0fdd0: ('drop_in_place$LT$alloc..vec..Vec$LT$run..Row', 260, 'rust-core'),
    0x5b131a0: ('extend..ListVecFolder', 260, 'rust-core'),
    0x5b6d160: ('CollectResult$LT$T$GT$$u20$as', 191, 'vendored-crates'),
}
GOT = {
    0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df490: (0x141e251, 'handle_alloc_error'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
}


def routes(t):
    output = []
    for caller, wrapper, collector, driver, bridge in PATHS:
        path = []
        def call(a, b, count=1):
            hits = [i for i, d in edges(t, a).values() if i.mnemonic == 'call' and d == b]
            require(len(hits) == count, (a, b))
            for i in hits:
                path.append(dict(start=hex(a), call=hex(i.address), raw=i.bytes.hex(), dest=hex(b)))
        call(caller, wrapper)
        call(wrapper, collector)
        for dest in (0x5b0fdd0, 0x562b200, 0x567a320):
            call(wrapper, dest)
        call(collector, 0x5b6d160)
        call(collector, driver)
        call(driver, bridge)
        call(bridge, 0x4d53a50)
        call(bridge, 0x5adf9c0)
        call(0x5adf9c0, 0x5b0da90, 2)
        require([len(t.body(x)) for x in (collector, driver, bridge)] == [424,324,1025], 'chain')
        output.append(path)
    path = []
    call(0x5b399f0, 0x4d53a50)
    call(0x5b399f0, 0x5b131a0)
    call(0x5b399f0, 0x562b200)
    call(0x5b399f0, 0x567a320, 2)
    output.append(path)
    return output

def build(dst, deps, source, units):
    dst.mkdir()
    (dst / 'run.rs').write_text(source)
    extern = []
    for name in ('rayon', 'tikv_jemallocator'):
        path, = deps.glob(f'lib{name}-*.rlib')
        extern += ['--extern', f'{name}={path}']
    subprocess.run([*fold.base.BASE, f'-Ccodegen-units={units}', '-Crelocation-model=pie',
                    '--crate-type=staticlib', '-Csave-temps', '-L', f'dependency={deps}',
                    *extern, '--out-dir', dst, dst/'run.rs', '-Clto=thin'], check=True)
    objects = [prior.read_object(p) for p in sorted(dst.glob('run.*.o'))]
    functions = {u[1]: u for u in prior.functions(objects)}
    return objects, functions


def check(t, image, a, unit, offset, dependency, driver=None):
    _, symbol, code, fields = unit
    native = t.body(a)
    relocs = prior.rows(fields)
    comparison = compare(code, native, relocs)
    require(len(code) == len(native) and comparison['relocation_qualified'], hex(a))
    decoded = edges(t, a)
    require(set(decoded) == {f[0] for f in fields}, 'missing relocation')
    linked = bytearray(code)
    links = []
    direct = {0x4c: (driver, 'collect_with_consumer'), 0x127: (0x5b0fdd0, DROP[0x5b0fdd0][0]),
              0x13c: (0x562b200, DROP[0x562b200][0]), 0x144: (0x567a320, DROP[0x567a320][0]),
              0x12f: (0x63f0a50, '_Unwind_Resume'), 0x14c: (0x63f0a50, '_Unwind_Resume')}
    for pos, kind, add, ref, *_ in fields:
        inst, va = decoded[pos]
        require(add == -4, 'addend')
        row = dict(offset=pos, instruction=hex(inst.address), target=hex(va),
                   symbol=base.parallel.stable(ref))
        if kind == 4:
            dest, token = direct[pos]
            require(driver and inst.mnemonic == 'call' and dest == va and token in ref, row)
            if dest == 0x63f0a50:
                require(prior.imports(t)[dest] == ref, 'PLT')
        else:
            dest, token = GOT[va]
            require(kind == 9 and t.relative[va] == dest and token in ref, row)
            require(driver or va == 0x64df4a0, 'drop allocator')
            row['destination'] = hex(dest)
        links.append(row)
        struct.pack_into('<i', linked, pos, va-a-pos+add)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require((src['personality'], dst['personality']) ==
            (('rust_eh_personality', '0x5cad7b0') if driver else (None, None)), 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src.get('lsda') == dst.get('lsda'), (hex(a),status))
    mask = {p+i for p in decoded for i in range(4)}
    for pos in range(len(native)):
        changed = bytearray(native)
        changed[pos] ^= 1
        require(compare(code, changed, relocs)['relocation_qualified'] == (pos in mask)
                and linked != changed, 'mutation')
    if driver:
        other = bytearray(native)
        swap = next(x[2] for x in PATHS if x[2] != driver)
        struct.pack_into('<i', other, 0x4c, swap-a-0x50)
        require(compare(code, other, relocs)['relocation_qualified'] and linked != other, 'swap')
    hits = [b for b,f in t.fdes.items() if f['end']-b == len(code)
            and prior.qualifies(code, t.body(b), fields)]
    expected = [p[1] for p in PATHS] if driver else [b for b, (_,n,_) in DROP.items() if n == len(code)]
    if len(code) == 260:
        expected.extend([0x4deb3c0, 0x4f2e2a0, 0x51b49f0])
    require(sorted(expected) == sorted(hits), hits)
    print('census', hex(a), [hex(h) for h in hits])
    return dict(start=a, end=a+len(code), fde=t.fdes[a], symbol=base.parallel.stable(symbol),
                dependency=dependency, units=4 if driver else (5 if a == 0x5b131a0 else 8), hits=hits, source_offset=offset,
                source_body_sha256=sha(code), target_body_sha256=sha(native), comparison=comparison,
                relocations=relocs, bindings=links, source_frame=src, target_frame=dst, unwind=status)


def replay(t, tmp, deps):
    source = (HERE/'rows.rs').read_text()
    image = unwind.Image(t.data)
    paths = routes(t)
    def run(name):
        _, four = build(tmp/(name+'4'), deps, source, 4)
        _, five = build(tmp/(name+'5'), deps, source, 5)
        _, eight = build(tmp/(name+'8'), deps, source, 8)
        wrapper, = [u for s,u in four.items() if 'collect_vec_list' in s]
        child = four[wrapper[3][0][3]]
        require(len(child[2]) == 400, 'collector shape')
        code = bytearray(wrapper[2])
        rows = [check(t, image, a, wrapper, 0, 'vendored-crates', c) for _,a,c,_,_ in PATHS]
        for a,(token,n,dep) in DROP.items():
            functions = five if a == 0x5b131a0 else eight
            unit, = [u for s,u in functions.items() if token in s and len(u[2]) == n]
            rows.append(check(t, image, a, unit, len(code), dep))
            code.extend(unit[2])
        return bytes(code),rows
    code,rows = run('first')
    require((code,rows) == run('repeat'), 'repeat')
    variant = source.replace('Detail([u64; 4], Vec<u8>, [u64; 11])',
                             'Detail([u64; 5], Vec<u8>, [u64; 10])')
    require(variant != source, 'offset control')
    _, changed = build(tmp/'shifted', deps, variant, 8)
    for a,(token,n,_) in DROP.items():
        if a == 0x5b131a0:
            continue
        candidates = [u for s,u in changed.items() if token in s]
        require(candidates and not any(prior.qualifies(u[2], t.body(a), u[3])
                                       for u in candidates), hex(a))
    print('shifted nested Vec +32 to +40 at equal size rejected in five cleanup bodies')
    for row in rows:
        r = row['comparison']
        print(hex(row['start']), row['dependency'], 'raw',r['raw_equal_bytes'],'/',row['end']-row['start'],
              'outside',r['equal_non_relocation_bytes'],'fields',len(row['bindings']), 'unwind equal')
    print('all single-byte mutations and collector swaps rejected; inner collector 400 vs 424 excluded')
    return code,dict(target_sha256=SHA, source_sha256=sha(source.encode()), routes=paths, records=rows)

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
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
