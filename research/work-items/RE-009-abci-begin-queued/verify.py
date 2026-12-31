"""RE-009 #3923. Queued deque job with a split panic cleanup sequence."""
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
JOB, JOIN, SLICE = 0x565e5f0, 0x59dd7b0, 0x5b34860
DIRECT = {0x33: (0x5bbd780, 'FnOnce9call_once'), 0x84: (SLICE, 'bridge_producer_consumer6helper'),
          0x202: (0x5bc0de0, 'wake_specific_thread')}
GOT = {0x49: 0x64e4e70, 0xdc: 0x64df4a0, 0x1a4: 0x64df4a0, 0x21d: 0x64e0be0,
       0x239: 0x64df830, 0x268: 0x64df4a0, 0x2a4: 0x64e0be0, 0x2ac: 0x64df4c0,
       0x2b5: 0x64dfe88, 0x2bc: 0x64dfe90, 0x2fe: 0x64e6fb8, 0x306: 0x64df4c0}
SLOTS = {**compact.SLOTS, 0x64e0be0: (0x5bc2520, '9drop_slow'),
         0x64e6fb8: (0x5bbf660, 'AbortIfPanic')}
TLS = {0x2c9: 0, 0x2db: 8}
PEERS = {0x2a10bb0: 0x29fb660, 0x2a15fb0: 0x29f8bc0, 0x56629a0: 0x5b3b930}


def cleanup(raw, obj=False):
    # dec fs:[count], spill the two return registers, clear fs:[count+8].
    dec = bytes.fromhex('6448ff0c25')
    saves = bytes.fromhex('48894424204889542418')
    clear = bytes.fromhex('64c60425')
    count = bytes(4) if obj else struct.pack('<i', -1120)
    flag = bytes(4) if obj else struct.pack('<i', -1112)
    return raw[0x2c4:0x2e0] == dec + count + saves + clear + flag + b'\0'


def measure(t, image, objects, fs, u):
    code, fields = u[2:]
    native = t.body(JOB)
    require(len(code) == len(native) == 778 and len(fields) == 18, 'extent')
    require(cleanup(code, True) and cleanup(native), 'full panic cleanup')
    require([f[:3] for f in fields if f[1] == 23] == [(p, 23, add) for p, add in TLS.items()],
            'panic fields')
    require(len({f[3] for f in fields if f[1] == 23}) == 1, 'panic symbol')
    # The optional shared recognizer only understands contiguous or single-save
    # forms. Keep its result and require the two-store form above independently.
    try:
        result = compare(code, native, prior.rows(fields))
        require(result['relocation_qualified'], result)
        generic = 'accepted'
    except ValueError as err:
        generic = str(err)
        require(generic == 'Unexpected TPOFF32 instruction', generic)
    rows = [dict(offset=p, kind=k, width=4, addend=add) for p,k,add,*_ in fields]
    result = compare(code, native, rows)
    require(result['relocation_qualified'], result)
    edges = base.edges(t, JOB)
    require(set(edges) == set(DIRECT) | set(GOT) | {0x233}, 'operands')
    require(sorted(set(edges) | set(TLS)) == [f[0] for f in fields], 'coverage')
    placed, links = bytearray(code), []
    for f in fields:
        p, k, add, ref, *_ = f
        require(code[p:p+4] == bytes(4), ref)
        row = dict(offset=p, symbol=base.parallel.stable(ref))
        if p in TLS:
            require('LOCAL_PANIC_COUNT' in ref, ref)
            disp = -1120 + add
            row.update(fs_offset=disp, raw=native[p:p+4].hex())
        else:
            ins, va = edges[p]
            require(add == -4, ref)
            disp = va-JOB-p-4
            row.update(instruction=hex(ins.address), target=hex(va), raw=ins.bytes.hex())
            if p in DIRECT:
                dest, token = DIRECT[p]
                require(k == 4 and va == dest and token in ref and ins.mnemonic == 'call', row)
                child = fs[ref.removeprefix('.text.')]
                row.update(source_length=len(child[2]), target_length=len(t.body(dest)),
                           qualifies=prior.qualifies(child[2], t.body(dest), child[3]))
                require(row['qualifies'] == (p == 0x202), row)
            elif p in GOT:
                dest, token = SLOTS[GOT[p]]
                require(k == 9 and va == GOT[p] and token in ref and t.relative[va] == dest
                        and ins.mnemonic == ('mov' if p in (0xdc, 0x2bc) else 'call'), row)
                row['destination'] = hex(dest)
            else:
                require(k == 2 and ins.mnemonic == 'lea' and va == 0x64ab630, row)
                loc = base.parallel.bind_constant(t, objects, u, f, va)
                row['location'] = base.parallel.crate_path(loc['location'])
                require(row['location'] == 'rayon-core/src/job.rs:119:46', row)
        links.append(row)
        struct.pack_into('<i', placed, p, disp)
    require(placed == native, 'placement replay')
    src, dst = base.frame(u), image.frame(JOB)
    require((src['personality'], dst['personality']) == ('rust_eh_personality', '0x5cad7b0'), 'EH')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], status)
    return dict(start=JOB, end=JOB+len(code), fde=t.fdes[JOB], source_offset=0,
                source_body_sha256=sha(code), target_body_sha256=sha(native),
                symbol=base.parallel.stable(u[1]), comparison=result, bindings=links,
                relocations=rows, source_frame=src, target_frame=dst, unwind=status,
                source_cleanup=code[0x2c4:0x2e0].hex(), target_cleanup=native[0x2c4:0x2e0].hex(),
                generic_cleanup=generic)


def replay(t, tmp, deps):
    source = (compact.HERE/'compact.rs').read_text()
    trace = compact.routes(t)
    for a,p,dest in [(compact.CHAIN,0x79,JOIN), (JOIN,0xe0,JOB), (JOIN,0x265,JOB),
                     (JOIN,0x1d1,SLICE), (compact.INLINE,0x7b,SLICE)]:
        ins, va = base.edges(t,a)[p]
        require(va == dest and ins.mnemonic == ('lea' if va == JOB else 'call'), hex(a))
        trace.append(dict(start=hex(a), length=len(t.body(a)), site=hex(ins.address),
                          raw=ins.bytes.hex(), dest=hex(va)))
    image = unwind.Image(t.data)

    def run(name):
        objects, fs = compact.lists.build(tmp/name, deps, source, 8)
        parent, = [u for u in fs.values() if 'join_context28_' in u[1]
                   and prior.qualifies(u[2], t.body(JOIN), u[3])]
        refs = {p: ref for p, k, add, ref, *_ in parent[3] if k == 2 and '7execute' in ref}
        require(set(refs) == {0xe0, 0x265} and len(set(refs.values())) == 1, refs)
        u = fs[refs[0xe0].removeprefix('.text.')]
        require('StackJob' in u[1], u[1])
        return u[2], measure(t, image, objects, fs, u)

    code, row = run('first')
    require((code,row) == run('second'), 'repeat')
    native, rr = t.body(JOB), row['relocations']
    hits = sorted(x for x,f in t.fdes.items() if f['end']-x == len(code)
                  and compare(code,t.body(x),rr)['relocation_qualified'])
    require(hits == sorted([JOB,*PEERS]), hits)
    mask = {r['offset']+i for r in rr for i in range(4)}
    for p in range(len(native)):
        bad = bytearray(native)
        bad[p] ^= 1
        require(compare(code,bad,rr)['relocation_qualified'] == (p in mask)
                and cleanup(bad) == (not 0x2c4 <= p < 0x2e0)
                and sha(bad) != row['target_body_sha256'], 'mutation')
    swaps = []
    for peer, helper in PEERS.items():
        edges = base.edges(t, peer)
        require(edges[0x84][1] == helper and cleanup(t.body(peer)), hex(peer))
        for p, (_, dest) in edges.items():
            if base.edges(t,JOB)[p][1] == dest:
                continue
            bad = bytearray(native)
            struct.pack_into('<i', bad, p, dest-JOB-p-4)
            require(compare(code,bad,rr)['relocation_qualified'] and cleanup(bad)
                    and sha(bad) != row['target_body_sha256'], 'swap')
            swaps.append(dict(peer=hex(peer), offset=p, target=hex(dest)))
    require(len(swaps) == 5, swaps)
    r = row['comparison']
    print(hex(JOB), 'raw', r['raw_equal_bytes'], '/', len(code), 'outside',
          r['equal_non_relocation_bytes'], 'fields', len(rr), 'unwind', row['unwind'])
    print('shared TLS check:', row['generic_cleanup'])
    print('two-store check passed', row['target_cleanup'])
    print('778 mutations, 72 mask survivors, 64 survive TLS, 5 swaps, 0 placement survivors')
    print('hits', [hex(x) for x in hits])
    for b in row['bindings']:
        print(hex(b['offset']), b.get('target', b.get('fs_offset')),
              b.get('qualifies', b.get('location', b.get('symbol'))))
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=[row],
                      routes=trace, hits=hits, swaps=swaps)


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
