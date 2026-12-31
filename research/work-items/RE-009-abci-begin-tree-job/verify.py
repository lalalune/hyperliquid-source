"""RE-009 #3923. Tree pruning job and its cleanup from the same join."""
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
    'compact', 'research/work-items/RE-009-abci-begin-compact/verify.py')
compact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compact)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = compact.base, compact.fold, compact.prior
JOB, DROP, JOIN, TREE = 0x5665070, 0x5a553a0, 0x59e0c70, 0x5b39ef0
DIRECT = {TREE: 'bridge_producer_consumer6helper', 0x5bc0de0: 'wake_specific_thread',
          0x63f0a50: '_Unwind_Resume'}
SLOTS = {**compact.SLOTS, 0x64e0be0: (0x5bc2520, '9drop_slow'),
         0x64e6fb8: (0x5bbf660, 'AbortIfPanic')}
LOCS = {0x64ab630: 'rayon-core/src/job.rs:119:46',
        0x64ab228: 'rayon/src/iter/plumbing/mod.rs:427:25'}
TLS = {0x2ab: 0, 0x2bd: 8}
TARGETS = {
    JOB: (747, [TREE, 0x64df4a0, 0x64df4a0, 0x5bc0de0, 0x64e0be0, 0x64ab630,
                0x64df830, 0x64ab228, 0x64df848, 0x64df4a0, 0x64e0be0, 0x64df4c0,
                0x64dfe88, 0x64dfe90, 0x64e6fb8, 0x64df4c0], [0x565ccf0]),
    DROP: (334, [0x64df4a0, 0x64df4a0, 0x64df4a0, 0x63f0a50], [0x29f2090, 0x563e1d0]),
}


def cleanup(raw, obj=False):
    count = bytes(4) if obj else struct.pack('<i', -1120)
    flag = bytes(4) if obj else struct.pack('<i', -1112)
    return raw[0x2a6:0x2c2] == (bytes.fromhex('6448ff0c25') + count +
                                bytes.fromhex('4889442420488954241864c60425') + flag + b'\0')


def measure(t, image, objects, fs, a, u, offset):
    code, fields = u[2:]
    native = t.body(a)
    size, expected, peers = TARGETS[a]
    require(len(code) == len(native) == size, 'extent')
    tls = TLS if a == JOB else {}
    if tls:
        require(cleanup(code, True) and cleanup(native), 'panic cleanup')
        require(len({f[3] for f in fields if f[1] == 23}) == 1, 'panic symbol')
    require([f[:3] for f in fields if f[1] == 23] == [(p, 23, add) for p, add in tls.items()],
            'panic fields')
    try:
        require(compare(code, native, prior.rows(fields))['relocation_qualified'], 'generic')
        generic = 'accepted'
    except ValueError as err:
        generic = str(err)
        require(a == JOB and generic == 'Unexpected TPOFF32 instruction', generic)
    rows = [dict(offset=p, kind=k, width=4, addend=add) for p,k,add,*_ in fields]
    result = compare(code, native, rows)
    require(result['relocation_qualified'], result)
    edges = base.edges(t, a)
    require([edges[p][1] for p in sorted(edges)] == expected, 'operands')
    require(sorted(set(edges) | set(tls)) == [f[0] for f in fields], 'coverage')
    placed, links = bytearray(code), []
    for f in fields:
        p, k, add, ref, *_ = f
        require(code[p:p+4] == bytes(4), ref)
        row = dict(offset=p, symbol=base.parallel.stable(ref))
        if p in tls:
            require('LOCAL_PANIC_COUNT' in ref, ref)
            disp = -1120 + add
            row.update(fs_offset=disp, raw=native[p:p+4].hex())
        else:
            ins, va = edges[p]
            require(add == -4, ref)
            disp = va-a-p-4
            row.update(instruction=hex(ins.address), target=hex(va), raw=ins.bytes.hex())
            if va in DIRECT:
                require(k == 4 and DIRECT[va] in ref and ins.mnemonic == 'call', row)
                if va == 0x63f0a50:
                    require(prior.imports(t)[va] == ref, 'PLT')
                else:
                    child = fs[ref.removeprefix('.text.')]
                    row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                               qualifies=prior.qualifies(child[2], t.body(va), child[3]))
                    require(row['qualifies'] == (va != TREE), row)
            elif va in SLOTS:
                dest, token = SLOTS[va]
                op = 'mov' if p in (0xad, 0x29e, 0x4f) else 'jmp' if p == 0x10b else 'call'
                require(k == 9 and token in ref and t.relative[va] == dest and ins.mnemonic == op, row)
                row['destination'] = hex(dest)
            else:
                require(k == 2 and ins.mnemonic == 'lea', row)
                loc = base.parallel.bind_constant(t, objects, u, f, va)
                row['location'] = base.parallel.crate_path(loc['location'])
                require(row['location'] == LOCS[va], row)
        links.append(row)
        struct.pack_into('<i', placed, p, disp)
    require(placed == native, 'placement')
    src, dst = base.frame(u), image.frame(a)
    require((src['personality'], dst['personality']) == ('rust_eh_personality', '0x5cad7b0'), 'EH')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], status)
    hits = sorted(x for x,f in t.fdes.items() if f['end']-x == size
                  and compare(code,t.body(x),rows)['relocation_qualified'])
    require(hits == sorted([a,*peers]), hits)
    mask = {r['offset']+i for r in rows for i in range(4)}
    for p in range(size):
        bad = bytearray(native)
        bad[p] ^= 1
        require(compare(code,bad,rows)['relocation_qualified'] == (p in mask)
                and (not tls or cleanup(bad) == (not 0x2a6 <= p < 0x2c2))
                and placed != bad, 'mutation')
    swaps = []
    for peer in peers:
        other = base.edges(t, peer)
        require(other.keys() == edges.keys(), 'peer fields')
        for p, (_, dest) in other.items():
            if edges[p][1] == dest:
                continue
            bad = bytearray(native)
            struct.pack_into('<i', bad, p, dest-a-p-4)
            require(compare(code,bad,rows)['relocation_qualified'] and cleanup(bad)
                    and placed != bad, 'swap')
            swaps.append([peer,p,dest])
    require(swaps == ([[0x565ccf0,0x56,0x5b38120]] if tls else []), swaps)
    return dict(start=a, end=a+size, fde=t.fdes[a], source_offset=offset, hits=hits, swaps=swaps,
                source_body_sha256=sha(code), target_body_sha256=sha(native),
                symbol=base.parallel.stable(u[1]), comparison=result, bindings=links,
                relocations=rows, source_frame=src, target_frame=dst, unwind=status,
                generic_check=generic, mask_survivors=len(mask))


def replay(t, tmp, deps):
    source = (compact.HERE/'compact.rs').read_text()
    trace = compact.routes(t)
    for a,p,dest in [(0x5b3d8e0,0x97,TREE), (TREE,0x26d,0x59ee150), (0x59ee150,0x50,JOIN),
                     (JOIN,0xf6,JOB), (JOIN,0x47f,DROP), (JOIN,0x1a5,TREE),
                     (JOIN,0x364,0x54459e0), (0x54459e0,0x4a,TREE), (JOB,0x56,TREE)]:
        ins, va = base.edges(t,a)[p]
        require(va == dest and ins.mnemonic == ('lea' if va == JOB else 'call'), hex(a))
        trace.append(dict(start=hex(a), length=len(t.body(a)), site=hex(ins.address),
                          raw=ins.bytes.hex(), dest=hex(va)))
    image = unwind.Image(t.data)

    def run(name):
        objects, fs = compact.lists.build(tmp/name, deps, source, 8)
        parent, = [u for u in fs.values() if 'join_context28_' in u[1]
                   and prior.qualifies(u[2], t.body(JOIN), u[3])]
        refs = {p: ref for p, k, add, ref, *_ in parent[3]}
        job, drop, inline = [fs[refs[p].removeprefix('.text.')] for p in (0xf6,0x47f,0x364)]
        require('7execute' in job[1] and 'DrainProducer' in drop[1] and 'StackJob' in drop[1], 'job')
        require(prior.qualifies(inline[2], t.body(0x54459e0), inline[3]), 'inline')
        for u,p in [(job,0x56),(inline,0x4a)]:
            require([f[3] for f in u[3] if f[0] == p] == [refs[0x1a5]], 'shared worker')
        code, records = b'', []
        for a,u in [(JOB,job),(DROP,drop)]:
            records.append(measure(t,image,objects,fs,a,u,len(code)))
            code += u[2]
        return code, records, sha(parent[2]), sha(inline[2])

    result = run('first')
    require(result == run('second'), 'repeat')
    code, records, parent_sha, inline_sha = result
    for row in records:
        r = row['comparison']
        print(hex(row['start']), 'raw', r['raw_equal_bytes'], '/', r['bytes'], 'outside',
              r['equal_non_relocation_bytes'], 'fields', len(row['relocations']), 'unwind', row['unwind'])
        print('shared check', row['generic_check'], 'mask survivors', row['mask_survivors'],
              'peer substitutions', len(row['swaps']), 'placement survivors 0')
        print('hits', [hex(x) for x in row['hits']])
        for b in row['bindings']:
            print(hex(b['offset']), b.get('target', b.get('fs_offset')),
                  b.get('qualifies', b.get('location', b.get('symbol'))))
    print('two-save TLS cleanup', t.read(JOB+0x2a6,28).hex())
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=records,
                      routes=trace, join_sha256=parent_sha, inline_sha256=inline_sha)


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
