"""RE-009 #3923. Begin-block join on mutable 288-byte entries."""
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
JOIN = 0x59e5780
PEER = 0x59e65e0
spec = importlib.util.spec_from_file_location(
    'visit', 'research/work-items/RE-009-abci-begin-visit/verify.py')
visit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visit)
DIRECT = {
    0xc8: (0x4e2cdf0, '6resize'), 0xfd: (0x5660240, '7execute'),
    0x1f7: (0x5942dc0, '5visit17h'),
    0x27d: (0x59eeab0, 'in_worker17h'), 0x2a6: (0x4e2cc90, '3pop'),
    0x2b7: (0x4e2d200, '5steal'), 0x3a0: (0x5445e40, '10run_inline'),
    0x493: (0x5a4eaa0, 'StackJob'),
    0x49b: (0x63f0a50, '_Unwind_Resume')
}
SLOTS = {
    0x3db: (0x64df6b8, 0x1680e80, 'panic_fmt'),
    0x33c: (0x64e6ca0, 0x5bbebc0, 'resume_unwinding'),
    0x3bd: (0x64e6ca8, 0x5bc0d90, 'wake_any_threads'),
    0x3f9: (0x64df730, 0x1680e60, '5panic'),
    0x40a: (0x64e6cb0, 0x5bbbb60, 'wait_until_cold'),
    0x41c: (0x64df848, 0x1681e40, 'panic_const_sub_overflow'),
    0x42b: (0x64df848, 0x1681e40, 'panic_const_sub_overflow'),
    0x43a: (0x64df870, 0x1681dc0, 'panic_const_mul_overflow'),
    0x44d: (0x64dfe88, 0x5bb19f0, '__rust_panic_cleanup'),
    0x457: (0x64dfe90, 0x6500090, 'GLOBAL_PANIC_COUNT'),
    0x481: (0x64e6cb8, 0x5bc0aa0, 'join_recover_from_panic'),
    0x4a1: (0x64df4c0, 0x1680cab, 'panic_in_cleanup')
}
DATA = {0x3c9: 0x93ebae, 0x3d0: 0x64bcc08, 0x3e7: 0x928c8c, 0x3ee: 0x64a8868, 0x416: 0x649d830,
        0x425: 0x64b7058, 0x434: 0x649d848}
TLS = {0x464: 0, 0x46c: 8}


def constant(t, objects, unit, f, va):
    if f[0] == 0x3c9:
        obj, idx, off = base.parallel.prior.data(objects, unit[0], *f[3:])
        require(obj.read(idx)[off:] == t.read(va, 9) == b'mid > len', 'message')
        return dict(constant='mid > len')
    if f[0] not in (0x416, 0x434):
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
    require((line, col, other, column) == {0x416: (87,30,64,33),
                                           0x434: (427,29,407,29)}[f[0]], 'deque positions')
    return dict(source=['crossbeam-deque-0.8.8/src/deque.rs', line, col],
                target_location=['crossbeam-deque/src/deque.rs', other, column], equal=False)


def measure(t, image, objects, fs, u):
    code, fields = u[2:]
    native = t.body(JOIN)
    require(len(code) == len(native) == 1189 and len(fields) == 30, 'extent')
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
                require((k, ins.mnemonic) == ((2, 'lea') if p == 0xfd else (4, 'call'))
                        and va == dest and token in sym, row)
                if p == 0x49b:
                    require(prior.imports(t)[va] == sym, 'PLT')
                else:
                    child = fs[sym.removeprefix('.text.')]
                    row.update(source_length=len(child[2]), target_length=len(t.body(va)),
                               qualifies=prior.qualifies(child[2], t.body(va), child[3]))
                    if p in (0x2a6, 0x3a0, 0x493):
                        require(row['qualifies'], row)
            elif p in SLOTS:
                slot, dest, token = SLOTS[p]
                require(k == 9 and ins.mnemonic == ('mov' if p == 0x457 else 'call')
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
        objects, fs = lists.build(tmp/name, deps, source, 8)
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
    require(hits == [JOIN, PEER], hits)
    decoded, twin = base.edges(t, JOIN), base.edges(t, PEER)
    swaps = {p: twin[p][1] for p in decoded if decoded[p][1] != twin[p][1]}
    require(decoded.keys() == twin.keys() and swaps == {
        0xfd: 0x566c4d0, 0x1f7: 0x5943f40, 0x27d: 0x59eef80, 0x3a0: 0x5446370}, swaps)
    mask = {p+i for p, k, *_ in fields if k != 23 for i in range(4)}
    for p in range(len(code)):
        bad = bytearray(native)
        bad[p] ^= 1
        require(prior.qualifies(code, bad, fields) == (p in mask)
                and sha(bad) != row['placement_sha256'], 'bit control')
    for p, destination in swaps.items():
        bad = bytearray(native)
        struct.pack_into('<i', bad, p, destination-JOIN-p-4)
        require(prior.qualifies(code, bad, fields) and destination != DIRECT[p][0]
                and sha(bad) != row['placement_sha256'], 'swap')
    r = row['comparison']
    print(hex(JOIN), 'raw', r['raw_equal_bytes'], '/', len(code), 'outside',
          r['equal_non_relocation_bytes'], 'fields', len(fields), 'unwind equal')
    print('1189 mutations, 112 mask survivors, 4 swaps, no placement survivors')
    print('deque location mismatches 87:30 vs 64:33 and 427:29 vs 407:29')
    print('excluded peer', hex(PEER), peer['length'], peer['comparison']['raw_equal_bytes'])
    for record in row['bindings']:
        print(hex(record['offset']), record.get('target', record.get('fs_offset')),
              record.get('qualifies', record.get('constant', record.get('location', record.get('symbol')))))
    controls = {}
    for name, variant in [('wide', source.replace('[u64; 36]', '[u64; 37]')),
                          ('scratch', (visit.HERE/'visit.rs').read_text())]:
        require(variant != source, name)
        objs, _ = lists.build(tmp/name, deps, variant, 8)
        alts = [u for u in prior.functions(objs) if 'join_context28_' in u[1]]
        require(alts and not any(prior.qualifies(u[2], native, u[3]) for u in alts), name)
        controls[name] = sorted(len(u[2]) for u in alts)
        print('rejected', name, controls[name])
    return code, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=[row],
                      routes=[visit.trace(t, route) for route in visit.ROUTES], excluded_peer=peer,
                      hits=hits, controls=controls, swaps={hex(k): hex(x) for k,x in swaps.items()})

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
