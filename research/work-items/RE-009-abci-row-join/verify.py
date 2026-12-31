"""RE-009 #3923. Rayon join on filtered borrowed entries."""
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
JOIN = 0x54494d0
PEER = 0x59dd2e0
BRIDGE = 0x5b399f0
DIRECT = {
    0xd0: (0x4e2cdf0, '6resize'), 0x105: (0x5669c40, '7execute'),
    0x1c1: (BRIDGE, 'bridge_producer_consumer6helper'), 0x212: (0x4e2cc90, '3pop'),
    0x227: (0x4e2d200, '5steal'), 0x382: (0x5445d10, '10run_inline'),
    0x492: (0x567a320, 'linked_list'), 0x49c: (0x5624aa0, 'StackJob'),
    0x4af: (0x567a320, 'linked_list'), 0x4b7: (0x63f0a50, '_Unwind_Resume')
}
SLOTS = {
    0x2c3: (0x64e6ca0, 0x5bbebc0, 'resume_unwinding'),
    0x3cd: (0x64e6ca8, 0x5bc0d90, 'wake_any_threads'),
    0x3eb: (0x64df730, 0x1680e60, '5panic'),
    0x401: (0x64e6cb0, 0x5bbbb60, 'wait_until_cold'),
    0x413: (0x64df848, 0x1681e40, 'panic_const_sub_overflow'),
    0x422: (0x64df848, 0x1681e40, 'panic_const_sub_overflow'),
    0x431: (0x64df870, 0x1681dc0, 'panic_const_mul_overflow'),
    0x448: (0x64dfe88, 0x5bb19f0, '__rust_panic_cleanup'),
    0x452: (0x64dfe90, 0x6500090, 'GLOBAL_PANIC_COUNT'),
    0x47c: (0x64e6cb8, 0x5bc0aa0, 'join_recover_from_panic'),
    0x4a4: (0x64df4c0, 0x1680cab, 'panic_in_cleanup')
}
DATA = {0x3d9: 0x928c8c, 0x3e0: 0x64a8868, 0x40d: 0x649d830,
        0x41c: 0x64a8898, 0x42b: 0x649d848}
TLS = {0x45f: 0, 0x467: 8}


def routes(t):
    paths = []
    for caller, operand, dest in [
            (0x5669a00, 0x94, JOIN), (0x566b9c0, 0x90, JOIN),
            (JOIN, 0x1c1, BRIDGE), (JOIN, 0x382, 0x5445d10),
            (0x5445d10, 0x4b, BRIDGE), (BRIDGE, 0x123, 0x4d53a50),
            (BRIDGE, 0x3c5, 0x59ede00), (0x59ede00, 0x50, PEER),
            (PEER, 0x1be, BRIDGE), (0x5b34100, 0xb2, BRIDGE)]:
        inst, va = base.edges(t, caller)[operand]
        require(inst.mnemonic == 'call' and va == dest, 'wrong route')
        paths.append(dict(start=hex(caller), length=len(t.body(caller)),
                          site=hex(inst.address), raw=inst.bytes.hex(), dest=hex(va)))
    return paths


def constant(t, objects, unit, f, va):
    if f[0] not in (0x40d, 0x42b):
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
    require((line, col, other, column) == {0x40d: (87,30,64,33),
                                           0x42b: (427,29,407,29)}[f[0]], 'deque positions')
    return dict(source=['crossbeam-deque-0.8.8/src/deque.rs', line, col],
                target=['crossbeam-deque/src/deque.rs', other, column], equal=False)


def measure(t, image, objects, fs, u):
    code, fields = u[2:]
    native = t.body(JOIN)
    require(len(code) == len(native) == 1211 and len(fields) == 28, 'extent')
    result = compare(code, native, prior.rows(fields))
    require(result['relocation_qualified'], result)
    decoded = base.edges(t, JOIN)
    require(set(decoded) == set(DIRECT) | set(SLOTS) | set(DATA), 'decoded operands')
    require(set(decoded) | set(TLS) == {f[0] for f in fields}, 'field coverage')
    linked, links = bytearray(code), []
    for f in fields:
        p, k, add, sym, *_ = f
        row = dict(offset=p, symbol=base.parallel.stable(sym))
        if p in TLS:
            require(k == 23 and add == TLS[p] and 'LOCAL_PANIC_COUNT' in sym, row)
            disp = -1120 + add
            row.update(fs_offset=disp, raw=native[p:p+4].hex())
        else:
            ins, va = decoded[p]
            row.update(site=hex(ins.address), raw=ins.bytes.hex(), target=hex(va))
            require(add == -4, row)
            disp = va-JOIN-p-4
            if p in DIRECT:
                dest, token = DIRECT[p]
                require((k, ins.mnemonic) == ((2, 'lea') if p == 0x105 else (4, 'call'))
                        and va == dest and token in sym, row)
                if p == 0x4b7:
                    require(prior.imports(t)[va] == sym, 'PLT')
                else:
                    child = fs[sym.removeprefix('.text.')]
                    row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                               qualifies=prior.qualifies(child[2], t.body(va), child[3]))
                    if p in (0x212, 0x382, 0x49c):
                        require(row['qualifies'], row)
            elif p in SLOTS:
                slot, dest, token = SLOTS[p]
                require(k == 9 and ins.mnemonic == ('mov' if p == 0x452 else 'call')
                        and va == slot and t.relative[slot] == dest and token in sym, row)
                row.update(destination=hex(dest))
            else:
                require(k == 2 and ins.mnemonic == 'lea' and va == DATA[p], row)
                row.update(constant(t, objects, u, f, va))
        links.append(row)
        struct.pack_into('<i', linked, p, disp)
    require(linked == native, 'placement replay')
    src, dst = base.frame(u), image.frame(JOIN)
    require((src['personality'], dst['personality']) ==
            ('rust_eh_personality', '0x5cad7b0'), 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == 'equal' and src['lsda'] == dst['lsda'], 'unwind')
    return dict(start=JOIN, end=JOIN+len(code), fde=t.fdes[JOIN], source_offset=0,
                source_body_sha256=sha(code), target_body_sha256=sha(native),
                symbol=base.parallel.stable(u[1]), comparison=result, bindings=links,
                relocations=prior.rows(fields), source_frame=src, target_frame=dst,
                unwind=status, placement_sha256=sha(linked))


def replay(t,tmp,deps):
    source = (HERE/'join.rs').read_text()
    image = unwind.Image(t.data)
    def run(name):
        objects, fs = lists.build(tmp/name, deps, source, 4)
        units = list(prior.functions(objects))
        def select(a):
            unit, = [u for u in units if 'join_context' in u[1]
                     and prior.qualifies(u[2], t.body(a), u[3])]
            return unit
        u, other = select(JOIN), select(PEER)
        require(u[1].split('.llvm.')[0] == other[1].split('.llvm.')[0], 'peer')
        peer = dict(start=PEER, length=len(other[2]), sha256=sha(other[2]),
                    comparison=compare(other[2], t.body(PEER), prior.rows(other[3])))
        return u[2], measure(t, image, objects, fs, u), peer, u[3]
    code, row, peer, fields = run('first')
    require((code, row, peer) == run('second')[:3], 'repeat')
    native = t.body(JOIN)
    hits = [a for a,f in t.fdes.items() if f['end']-a == len(code)
            and prior.qualifies(code, t.body(a), fields)]
    require(hits == [JOIN], hits)
    mask = {p+i for p, k, *_ in fields if k != 23 for i in range(4)}
    for p in range(len(code)):
        bad = bytearray(native)
        bad[p] ^= 1
        require(prior.qualifies(code, bad, fields) == (p in mask)
                and sha(bad) != row['placement_sha256'], 'bit control')
    for p, destination in [(0x1c1,0x5b355d0), (0x105,0x5669a00), (0x382,0x5b399f0)]:
        bad = bytearray(native)
        struct.pack_into('<i', bad, p, destination-JOIN-p-4)
        require(prior.qualifies(code, bad, fields) and destination != DIRECT[p][0]
                and sha(bad) != row['placement_sha256'], 'swap')
    r = row['comparison']
    print(hex(JOIN), 'raw', r['raw_equal_bytes'], '/', len(code), 'outside',
          r['equal_non_relocation_bytes'], 'fields', len(fields), 'unwind equal')
    print('1211 mutations, 104 mask survivors, 3 swaps, no placement survivors')
    print('deque location mismatches 87:30 vs 64:33 and 427:29 vs 407:29')
    print('excluded peer', hex(PEER), peer['length'], peer['comparison']['raw_equal_bytes'])
    variant = source.replace('.map(|e| (&e.2, &e.0))', '').replace(
        'move |(a, val)| {', 'move |e| { let (a, val) = (&e.2, &e.0);')
    require(variant != source, 'variant')
    objs, _ = lists.build(tmp/'fused', deps, variant, 4)
    alts = [u for u in prior.functions(objs) if 'join_context28_' in u[1]]
    require(alts and not any(prior.qualifies(u[2], native, u[3]) for u in alts), 'fused')
    sizes = sorted(len(u[2]) for u in alts)
    print('rejected fused filter_map', sizes)
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=[row],
                      routes=routes(t), excluded_peer=peer, hits=hits, fused_lengths=sizes)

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
