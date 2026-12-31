"""RE-009 #3923. Queued jobs for the nested action checks."""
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
JOBS = [0x565d890, 0x56608b0]
WORKERS = [0x59ee070, 0x59eeb70]
JOINS = [0x59e3180, 0x59e0300]
BRIDGES = [0x5b3c230, 0x5b35f80]
DIRECT = {0x5b1b250: 'run..Status', 0x5bc0de0: 'wake_specific_thread',
          0x5b54f40: 'DrainProducer', **dict.fromkeys(BRIDGES, 'bridge_producer_consumer6helper')}
SLOTS = {**compact.SLOTS, 0x64e0be0: (0x5bc2520, '9drop_slow'),
         0x64e6fb8: (0x5bbf660, 'AbortIfPanic')}
LOCS = {0x64ab630: 'rayon-core/src/job.rs:119:46',
        0x64ab228: 'rayon/src/iter/plumbing/mod.rs:427:25'}
TLS = {0x2e7: 0, 0x2f7: 8}
COMMON = [0x5b1b250, 0x64df4a0, 0x5bc0de0, 0x64e0be0, 0x64ab630, 0x64df830, 0x64ab228,
          0x64df848, 0x64df4a0, 0x64e0be0, 0x64df4c0, 0x5b54f40, 0x64dfe88, 0x64dfe90,
          0x64df4c0, 0x5b1b250, 0x64df4c0, 0x64e6fb8, 0x64df4c0]


def cleanup(raw, obj=False):
    count = bytes(4) if obj else struct.pack('<i', -1120)
    flag = bytes(4) if obj else struct.pack('<i', -1112)
    return raw[0x2e2:0x2fc] == (bytes.fromhex('6448ff0c25') + count +
                                bytes.fromhex('48894424204989d764c60425') + flag + b'\0')


def measure(t, image, objects, fs, a, u, offset):
    code, fields = u[2:]
    native = t.body(a)
    i = JOBS.index(a)
    size, expected, peers = 888, [BRIDGES[i], *COMMON], [JOBS[1-i]]
    require(len(code) == len(native) == size, 'extent')
    tls = TLS
    require(cleanup(code, True) and cleanup(native), 'panic cleanup')
    require(len({f[3] for f in fields if f[1] == 23}) == 1, 'panic symbol')
    require([f[:3] for f in fields if f[1] == 23] == [(p, 23, add) for p, add in tls.items()],
            'panic fields')
    try:
        require(compare(code, native, prior.rows(fields))['relocation_qualified'], 'generic')
        generic = 'accepted'
    except ValueError as err:
        generic = str(err)
        require(generic == 'Unexpected TPOFF32 instruction', generic)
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
                child = fs[ref.removeprefix('.text.')]
                row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                           qualifies=prior.qualifies(child[2], t.body(va), child[3]))
                require(row['qualifies'] == (va not in [*BRIDGES, 0x5b1b250]), row)
                if va in BRIDGES:
                    require((row['source_length'],row['target_length']) == (733,2552), row)
            elif va in SLOTS:
                dest, token = SLOTS[va]
                op = 'mov' if p == 0x2da else 'call'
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
    require(src['cfa'] == dst['cfa'], 'CFA')
    require(status == 'equal' and src['lsda'] == dst['lsda'], status)
    hits = sorted(x for x,f in t.fdes.items() if f['end']-x == size
                  and compare(code,t.body(x),rows)['relocation_qualified'])
    require(hits == sorted([a,*peers]), hits)
    mask = {r['offset']+i for r in rows for i in range(4)}
    for p in range(size):
        bad = bytearray(native)
        bad[p] ^= 1
        require(compare(code,bad,rows)['relocation_qualified'] == (p in mask)
                and cleanup(bad) == (not 0x2e2 <= p < 0x2fc)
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
    require(swaps == [[JOBS[1-i],0xe2,BRIDGES[1-i]]], swaps)
    return dict(start=a, end=a+size, fde=t.fdes[a], source_offset=offset, hits=hits, swaps=swaps,
                source_body_sha256=sha(code), target_body_sha256=sha(native),
                symbol=base.parallel.stable(u[1]), comparison=result, bindings=links,
                relocations=rows, source_frame=src, target_frame=dst, unwind=status,
                generic_check=generic, mask_survivors=len(mask))


def replay(t, tmp, deps):
    model = Path('src/node115-abci/src/actions/prepare.rs').read_text()
    source = "mod row {\n" + model + "\n}\n" + (HERE/'rows.rs').read_text()
    trace = base.dispatch(t)
    roots = [('entry','check_first',0x564bc00,0x5b5c380,0x57c3bc0,0x5921e20),
             ('alternate','check_second',0x564b740,0x5b5c2d0,0x57c3a60,0x5921480)]
    for i,route in enumerate(trace):
        bridge, worker, join, job = BRIDGES[i], WORKERS[i], JOINS[i], JOBS[i]
        _, _, collector, driver, call, check = roots[i]
        require(hex(collector) == route['nested'], 'nested collector')
        route['edges'] = []
        for a,p,target in [(collector,0xc9,driver), (driver,0x41,call), (call,0x9f,bridge),
                           (bridge,0x261,check), (bridge,0x704,worker), (worker,0x68,join),
                           (join,0x126,job), (join,0x2a5,job), (join,0x215,bridge), (job,0xe2,bridge)]:
            ins, va = base.edges(t,a)[p]
            require(va == target and ins.mnemonic == ('lea' if target == job else 'call'), 'route')
            route['edges'].append(dict(start=hex(a), instruction=hex(ins.address),
                                       raw=ins.bytes.hex(), destination=hex(va)))
            print(hex(ins.address),ins.mnemonic,hex(va))
    image = unwind.Image(t.data)

    def run(name):
        objects, fs = compact.lists.build(tmp/name,deps,source,4)
        code, records, symbols, refs = b'', [], [], []
        for i, (entry,callback,*_) in enumerate(roots):
            parent, = [fs[s] for s in base.closure(fs,entry) if s in fs and len(fs[s][2]) == 1181]
            fields = {f[0]:f[3] for f in parent[3]}
            join_fields = [dict(offset=p,kind=k,width=4,addend=add) for p,k,add,*_ in parent[3]]
            require(compare(parent[2],t.body(JOINS[i]),join_fields)['relocation_qualified'], 'join')
            u = fs[fields[0x126].removeprefix('.text.')]
            ref = {f[0]:f[3] for f in u[3]}
            require(fields[0x126] == fields[0x2a5] and '7execute' in u[1] and ref[0xe2] == fields[0x215], 'join links')
            require(base.closure(fs,u[1]) & {'check_first','check_second'} == {callback}, 'callback')
            row = measure(t,image,objects,fs,JOBS[i],u,len(code))
            row.update(entry=entry,callback=callback,bridge=hex(BRIDGES[i]),join=hex(JOINS[i]),
                       join_sha256=sha(parent[2]))
            records.append(row)
            symbols.append(u[1])
            refs.append(ref)
            code += u[2]
        require(symbols[0] != symbols[1] and code[:888] == code[888:], 'distinct jobs')
        require([p for p in refs[0] if refs[0][p] != refs[1][p]] == [0xe2], 'distinct bridge')
        return code, records

    code, records = run('first')
    require((code,records) == run('second'), 'repeat')
    variant = source.replace('0x1a1,', '0x1a0,')
    require(source != variant, 'status control')
    _, fs = compact.lists.build(tmp/'control',deps,variant,4)
    for i,(entry,*_) in enumerate(roots):
        job, = [fs[s] for s in base.closure(fs,entry)
                if s in fs and '7execute' in s and len(fs[s][2]) == 888]
        r = [dict(offset=p,kind=k,width=4,addend=add) for p,k,add,*_ in job[3]]
        result = compare(job[2],t.body(JOBS[i]),r)
        require(not result['relocation_qualified'] and result['equal_non_relocation_bytes'] == 798, 'changed status tag')
        print(entry, 'status bound 0x1a0 rejected',result['equal_non_relocation_bytes'])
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
    print('two-save TLS cleanup', t.read(JOBS[0]+0x2e2,26).hex())
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=records,
                      routes=trace, model_sha256=sha(model.encode()))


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
