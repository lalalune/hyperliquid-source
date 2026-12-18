"""RE-009 #3923. Split deque path through begin-block user pruning."""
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

CHAIN, JOIN, INLINE, DROP = 0x5aabf80, 0x59dd7b0, 0x5447e40, 0x5a3f5d0
TARGETS = {
    CHAIN: (406, '15drive_unindexed', [0x5aac120]),
    JOIN: (1193, 'join_context28_', [0x3b8d020, 0x59dce30]),
    INLINE: (420, '10run_inline', [0x54473b0]),
    DROP: (302, 'StackJob', [0x29e2930, 0x5624cd0]),
}
DIRECT = {
    JOIN: 'join_context28_', INLINE: '10run_inline', DROP: 'StackJob',
    0x4f0b440: 'LocalKey', 0x59ea2f0: 'in_worker_cross',
    0x4e2cdf0: '6resize', 0x565e5f0: '7execute', 0x5bbd780: 'FnOnce9call_once',
    0x5b34860: 'bridge_producer_consumer6helper', 0x4e2cc90: '3pop', 0x4e2d200: '5steal',
    0x567a550: 'LinkedList', 0x63f0a50: '_Unwind_Resume', 0x562b0a0: 'UnsafeCell',
}
SLOTS = {
    0x64df4a0: (0x635de30, '_rjem_sdallocx'), 0x64df830: (0x1680c10, 'unwrap_failed'),
    0x64e4e70: (0x5bbc210, 'global_registry'),
    0x64e6ca0: (0x5bbebc0, 'resume_unwinding'),
    0x64e6ca8: (0x5bc0d90, 'wake_any_threads'),
    0x64df730: (0x1680e60, '5panic'),
    0x64e6cb0: (0x5bbbb60, 'wait_until_cold'),
    0x64df848: (0x1681e40, 'panic_const_sub_overflow'),
    0x64df870: (0x1681dc0, 'panic_const_mul_overflow'),
    0x64dfe88: (0x5bb19f0, '__rust_panic_cleanup'),
    0x64dfe90: (0x6500090, 'GLOBAL_PANIC_COUNT'),
    0x64e6cb8: (0x5bc0aa0, 'join_recover_from_panic'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup')

}
EDGES = {
    CHAIN: [0x64e4e70, JOIN, 0x64df4a0, 0x64b7070, 0x4f0b440, 0x59ea2f0],
    JOIN: [0x4e2cdf0, 0x565e5f0, 0x5bbd780, 0x64e4e70, 0x5b34860, 0x4e2cc90, 0x4e2d200,
           0x565e5f0, 0x64e6ca0, INLINE, 0x64e6ca8, 0x928c8c, 0x64a8868, 0x64df730,
           0x64e6cb0, 0x649d830, 0x64df848, 0x64b7058, 0x64df848, 0x649d848, 0x64df870,
           0x64dfe88, 0x64dfe90, 0x64e6cb8, 0x567a550, DROP, 0x567a550, 0x63f0a50, 0x64df4c0],
    INLINE: [0x5bbd780, 0x64e4e70, 0x5b34860, 0x64df4a0, 0x64df4a0, 0x64a8880,
             0x64df830, 0x64df4a0, 0x63f0a50, 0x562b0a0, 0x63f0a50, 0x64df4c0],
    DROP: [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50],
}


def routes(t):
    trace = []
    for a, p, dest in [(0x54b66b0, 0x54b8713-0x54b66b0, 0x929e38),
                       (0x54b66b0, 0x54b8800-0x54b66b0, 0x5b35340),
                       (0x5b35340, 0x167, 0x5942dc0), (0x5942dc0, 0x145, 0x5428fe0),
                       (0x5428fe0, 0x4f, CHAIN), (0x5428fe0, 0x5d, 0x5b3d8e0),
                       (0x565e5f0, 0x84, 0x5b34860)]:
        ins, va = base.edges(t, a)[p]
        require(dest == va and ins.mnemonic == ('lea' if va == 0x929e38 else 'call'), hex(a))
        trace.append(dict(start=hex(a), length=len(t.body(a)), site=hex(ins.address),
                          raw=ins.bytes.hex(), dest=hex(va)))
    require(t.read(0x929e38, 28) == b'prune_book_empty_user_states', 'step')
    for a, p, expected in [(0x5428fe0, 0x2f, '48833e007420'),
                           (0x5b34860, 0x46, '496bdf704983c668'),
                           (0x5b34860, 0x98, '4b8b4426e84b0b042675ec'),
                           (0x5bbd780, 0, '64488b042500000000488d8078fbffffc3')]:
        require(t.read(a+p,len(expected)//2).hex() == expected, hex(a+p))
        trace.append(dict(start=hex(a), length=len(t.body(a)), site=hex(a+p), raw=expected))
    return trace


def constant(t, objects, unit, f, va):
    if va == 0x64b7070:
        elf = base.parallel.prior
        obj, idx, off = elf.data(objects, unit[0], *f[3:])
        (_, k, add, ref, *_), = [r for r in elf.fields(obj, idx) if r[0] == off]
        require((k, add, t.relative[va]) == (1, 0, 0x5a398a0) and 'FnOnce9call_once' in ref,
                'LocalKey accessor')
        return dict(accessor=base.parallel.stable(ref), destination='0x5a398a0')
    if f[0] not in (0x3f8, 0x416):
        d = base.parallel.bind_constant(t, objects, unit, f, va)
        if 'location' in d:
            d['location'] = base.parallel.crate_path(d['location'])
        return d
    # These are actual mismatches. Keep the source and target coordinates separate.
    elf = base.parallel.prior
    obj, idx, off = elf.data(objects, unit[0], *f[3:])
    (_, add, _, at, start), = [r for p, *r in elf.fields(obj, idx) if p == off]
    size, line, col = struct.unpack_from('<QII', obj.read(idx), off+8)
    src = obj.read(at)[start+add:start+add+size].decode()
    n, other, column = struct.unpack('<QII', t.read(va+8, 16))
    dst = t.read(t.relative[va], n).decode()
    require(src.endswith('crossbeam-deque-0.8.8/src/deque.rs')
            and dst.endswith('crossbeam-deque/src/deque.rs'), 'deque paths')
    require((line, col, other, column) == {0x3f8: (87,30,64,33),
                                           0x416: (427,29,407,29)}[f[0]], 'deque positions')
    return dict(source=['crossbeam-deque-0.8.8/src/deque.rs', line, col],
                target_location=['crossbeam-deque/src/deque.rs', other, column], equal=False)


def qualified(code, native, rows):
    if len(code) != len(native):
        return False
    try:
        return compare(code, native, rows)['relocation_qualified']
    except (SystemExit, ValueError) as exc:
        if not any(x in str(exc) for x in ('TPOFF32', 'Relaxation bytes differ')):
            raise
        return False


def measure(t, image, objects, fs, a, unit, offset):
    code, fields = unit[2:]
    native = t.body(a)
    relocs = prior.rows(fields)
    if a == CHAIN:
        require(fields[0][:3] == (0x39, 22, -4) and 'WORKER_THREAD_STATE' in fields[0][3], 'worker TLS')
        relocs[0]['relaxation'] = 'gottpoff-ie-le'
    result = compare(code, native, relocs)
    require(result['relocation_qualified'] and len(code) == len(native) == TARGETS[a][0], result)
    decoded = base.edges(t, a)
    tls = {CHAIN: {0x39}, JOIN: {0x443, 0x44b}}.get(a, set())
    require([decoded[p][1] for p in sorted(decoded)] == EDGES[a], hex(a))
    require(sorted(set(decoded) | tls) == [f[0] for f in fields], 'coverage')
    linked, links = bytearray(code), []
    for f in fields:
        p, k, add, sym, *_ = f
        row = dict(offset=p, symbol=base.parallel.stable(sym))
        require(code[p:p+4] == bytes(4), 'object field')
        if k == 22:
            require(a == CHAIN and p == 0x39 and code[p-3:p].hex() == '4c8b35', 'mov r14')
            linked[p-3:p] = bytes.fromhex('49c7c6')
            disp = -1160
            row.update(fs_offset=disp, raw=native[p-3:p+4].hex())
        elif k == 23:
            require(a == JOIN and add == p-0x443 and 'LOCAL_PANIC_COUNT' in sym, row)
            disp = -1120 + add
            row.update(fs_offset=disp, raw=native[p:p+4].hex())
        else:
            ins, va = decoded[p]
            row.update(site=hex(ins.address), raw=ins.bytes.hex(), target=hex(va))
            require(add == -4, row)
            disp = va-a-p-4
            if va in DIRECT:
                require((k, ins.mnemonic) == ((2, 'lea') if va == 0x565e5f0 else (4, 'call'))
                        and DIRECT[va] in sym, row)
                if va == 0x63f0a50:
                    require(prior.imports(t)[va] == sym, 'PLT')
                else:
                    child = fs[sym.removeprefix('.text.')]
                    row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                               qualifies=prior.qualifies(child[2], t.body(va), child[3]))
                    if va in (INLINE, DROP, 0x4e2cc90, 0x567a550, 0x4f0b440, 0x59ea2f0, 0x562b0a0):
                        require(row['qualifies'], row)
            elif va in SLOTS:
                dest, token = SLOTS[va]
                load = va == 0x64dfe90 or (va == 0x64df4a0 and p in (0xc4, 0xa5, 0x39))
                require(k == 9 and ins.mnemonic == ('mov' if load else 'jmp' if a == DROP and p == 0xeb else 'call')
                        and t.relative[va] == dest and token in sym, row)
                row.update(destination=hex(dest))
            else:
                require(k == 2 and ins.mnemonic == 'lea', row)
                row.update(constant(t, objects, unit, f, va))
        links.append(row)
        struct.pack_into('<i', linked, p, disp)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require((src['personality'], dst['personality']) ==
            ((None, None) if a == CHAIN else ('rust_eh_personality', '0x5cad7b0')), 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], 'unwind')
    hits = sorted(x for x,f in t.fdes.items() if f['end']-x == len(code)
                  and qualified(code, t.body(x), relocs))
    require(hits == sorted([a, *TARGETS[a][2]]), hits)
    swaps = []
    for peer in TARGETS[a][2]:
        edges = base.edges(t, peer)
        require(decoded.keys() == edges.keys(), 'peer')
        for p, (_, dest) in edges.items():
            if decoded[p][1] == dest:
                continue
            bad = bytearray(native)
            struct.pack_into('<i', bad, p, dest-a-p-4)
            require(qualified(code, bad, relocs) and linked != bad, 'substitution')
            swaps.append(dict(peer=hex(peer), offset=p, destination=hex(dest)))
    mask = {p+i for p, k, *_ in fields if k != 23 for i in range(4)}
    for p in range(len(code)):
        bad = bytearray(native)
        bad[p] ^= 1
        require(qualified(code, bad, relocs) == (p in mask) and linked != bad, 'mutation')
    return dict(start=a, end=a+len(code), fde=t.fdes[a], source_offset=offset,
                source_body_sha256=sha(code), target_body_sha256=sha(native),
                symbol=base.parallel.stable(unit[1]), comparison=result, bindings=links,
                relocations=relocs, source_frame=src, target_frame=dst, unwind=status,
                hits=hits, substitutions=swaps, mutation_survivors=len(mask))


def replay(t, tmp, deps):
    source = (HERE/'compact.rs').read_text()
    image = unwind.Image(t.data)
    trace = routes(t)

    def run(name):
        code, records = b'', []
        for n, targets in [(4, [CHAIN]), (8, [JOIN, INLINE, DROP])]:
            objects, fs = lists.build(tmp/(name+str(n)), deps, source, n)
            for a in targets:
                size, token, _ = TARGETS[a]
                u, = [u for u in fs.values() if token in u[1] and len(u[2]) == size
                      and (a == CHAIN or prior.qualifies(u[2], t.body(a), u[3]))]
                records.append(measure(t, image, objects, fs, a, u, len(code)))
                code += u[2]
        return code, records

    code, records = run('first')
    require((code, records) == run('second'), 'repeat')
    for row in records:
        r = row['comparison']
        print(hex(row['start']), 'raw', r['raw_equal_bytes'], '/', r['bytes'], 'outside',
              r['equal_non_relocation_bytes'], 'fields', len(row['relocations']), 'unwind', row['unwind'])
        print('mask survivors', row['mutation_survivors'], 'substitutions', len(row['substitutions']),
              'placement survivors 0, hits', [hex(x) for x in row['hits']])
        for b in row['bindings']:
            print(hex(b['offset']), b.get('target', b.get('fs_offset')),
                  b.get('qualifies', b.get('location', b.get('constant', b.get('symbol')))))
    print('deque location mismatches 87:30 vs 64:33 and 427:29 vs 407:29')
    variant = source.replace('v.0[7]', 'v.0[6]')
    require(variant != source, 'variant')
    _, fs = lists.build(tmp/'control', deps, variant, 8)
    controls = []
    for a in (JOIN, INLINE, DROP):
        size, token, _ = TARGETS[a]
        hit = any(token in u[1] and prior.qualifies(u[2], t.body(a), u[3]) for u in fs.values())
        print('changed predicate', hex(a), 'still qualifies', hit)
        controls.append(hit)
    require(controls == [True]*3, 'predicate independence')
    variant = source.replace('set: &mut BTreeSet<Address>', 'set: &mut Vec<Address>')
    require(variant != source, 'vector variant')
    _, fs = lists.build(tmp/'vector', deps, variant, 8)
    hits = [any(token in u[1] and prior.qualifies(u[2], t.body(a), u[3]) for u in fs.values())
            for a, (_, token, _) in TARGETS.items() if a != CHAIN]
    print('vector output join, inline, drop', hits)
    require(hits == [True]*3, 'collection independence')
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()),
                      records=records, routes=trace, changed_predicate=controls, vector_output=hits)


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
