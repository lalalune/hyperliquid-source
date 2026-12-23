"""MIT. Compare the vote parent, policy, checked comparison and NoVoter advance."""
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from hashlib import sha256
import struct

D = Path(__file__).resolve().parent.relative_to(Path.cwd())
prior = run_path(str(D.parent/'outer-chain/replay.py'))
cmd, require, symbols, section, relocs, NODE, SHA, BASE, location = (
    prior[k] for k in 'cmd require symbols section relocs NODE SHA BASE location'.split())
VOTE, POLICY, CMP, STEP = 0x36874e0, 0x3bcad50, 0x422e280, 0x37cd3f0
LEAF, KV = 0x35c1da0, 0x34affe0
CALLER = D/'../../RE-001-node115-foundation-quorum-caller/caller.rs'


def build(folder, root, extra=()):
    folder.mkdir()
    lib = folder/'libnode115_base.rlib'
    cmd('rustc', '--edition=2024', '--crate-name=node115_base', '--crate-type=rlib',
        '-O', '-Coverflow-checks=yes', '-Crelocation-model=pie', '-Ccodegen-units=5',
        '-Cllvm-args=-import-instr-limit=60', *extra, root, '-o', lib)
    cmd('ar', 'x', lib, cwd=folder)
    cmd('ld', '-r', *sorted(folder.glob('*.o')), '-o', folder/'combined')
    return folder/'combined'


def verify(obj, blob, plans):
    syms = symbols(obj)
    frames = cmd('readelf', '-wf', NODE).splitlines()
    links = {}
    for va, (part, size, edges) in plans.items():
        frame, = [l for l in frames if f'pc={va:016x}..{va+size:016x}' in l]
        print(frame)
        name, = [k for k, (_, i, n) in syms.items() if part in k and (i, n) == (0, size)]
        links[va] = name
    for va, (_, size, edges) in plans.items():
        sec = syms[links[va]][0]
        a = section(obj, sec)
        b = blob[va-4096:va-4096+size]
        print(hex(va), links[va], 'target', b.hex(), 'source', a.hex())
        require(len(a) == size, 'extent')
        fixed = bytearray(a)
        flips = [0]
        for (off, mode, expr), (typ, pattern, dest) in zip(relocs(obj, sec), edges, strict=True):
            sym, add = expr.split('-')
            i = int(off, 16)
            require(pattern in sym and int(add, 16) == 4 and mode == 'R_X86_64_'+typ
                    and i >= flips[-1]+4 and a[i:i+4] == bytes(4), 'field')
            if sym in syms:
                print('object extent', syms[sym][2])
            require(links.setdefault(dest, sym) == sym, 'edge binding')
            fixed[i:i+4] = struct.pack('<i', dest-va-i-4)
            print(hex(va+i), mode, expr, hex(dest), fixed[i:i+4].hex())
            flips.append(i)
        require(fixed == b, 'resolved '+hex(va))
        print('raw', sum(x == y for x, y in zip(a,b)), 'outside', size-4*len(edges),
              'resolved', size, '/', size)
        for i in flips:
            bad = bytearray(b)
            bad[i] ^= 1
            require(fixed != bad, 'corruption')
            print('rejected xor 1', hex(va+i))
    return links


def inputs(paths, slots):
    blob = NODE.read_bytes()
    require(sha256(blob).hexdigest() == SHA, 'node')
    print('RE-008 #3926 Linux x86-64 node #115', SHA)
    for tool in 'rustc ar ld objdump readelf python3'.split():
        print(cmd(tool, '--version').splitlines()[0])
    for path in paths:
        print(path, sha256(path.read_bytes()).hexdigest())
    dynamic = cmd('readelf', '-Wr', NODE).splitlines()
    for slot, ref in slots.items():
        line, = [l for l in dynamic if l.startswith(f'{slot:016x} ')]
        require('RELATIVE' in line and int(line.split()[-1], 16) == ref, 'slot')
        print(line)
    return blob


def call(name, va):
    return 'PLT32', name, va


def step():
    return ('map..Iter', 316, [
        ('PC32', '.data.rel.ro', 0x646aa60), ('GOTPCREL', 'unwrap_failed', 0x64df830),
        call('next_leaf_edge', LEAF), call('into_kv', KV),
        ('PC32', '.data.rel.ro', 0x646ebd8), ('GOTPCREL', 'unwrap_failed', 0x64df830)])


def main():
    root = D/'root.rs'
    blob = inputs([root, D/'votes.rs', CALLER, BASE/'src/l1_map.rs'],
                  {0x646aa60: 0x43a956, 0x646ebd8: 0x43a956, 0x64df830: 0x1680c10,
                   0x64df4c0: 0x1680cab, 0x6475bd8: 0x449efc})
    plans = {
        VOTE: ('votes6quorum', 548, [
            call('9from_iter', 0x451db50), call('34selected_weight', POLICY),
            call('4drop', 0x392ea10), call('4next', STEP), call('4drop', 0x3935fe0),
            call('4drop', 0x392ea10), call('_Unwind_Resume', 0x63f0a50),
            ('GOTPCREL', 'panic_in_cleanup', 0x64df4c0)]),
        POLICY: ('34selected_weight', 304, [
            ('PC32', '.data.rel.ro', 0x6475bd8), call('15compare_weights', CMP)]),
        CMP: ('15compare_weights', 387, [
            call('12selected_sum', 0x43516d0), call('map..Iter', 0x37c4430)]),
        STEP: step()}
    with TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp).resolve()
        obj = build(t/'a', root)
        require(obj.read_bytes() == build(t/'b', root).read_bytes(), 'repeat')
        print('two identical objects', sha256(obj.read_bytes()).hexdigest())
        links = verify(obj, blob, plans)
        for va in [0x646aa60, 0x646ebd8]:
            path, line, col = location(obj, links[va])
            require(path == blob[0x43a956:0x43a956+95] and
                    blob[va-8192:va-8192+24] == struct.pack('<QQII', 0, 95, line, col), 'site')
        require(location(obj, links[0x6475bd8]) == (str(CALLER).encode(), 38, 5), 'caller')
        require(blob[0x6473bd8:0x6473bf0] == struct.pack('<QQII', 0,25,72,9), 'target site')
        cmd('rustc', '--edition=2024', '--test', '--crate-name=node115_base', '-O',
            '-Coverflow-checks=yes', root, '-o', t/'tests')
        print(cmd(t/'tests', '--test-threads=1').split('finished in')[0].rstrip())
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, 'final digest')


if __name__ == '__main__':
    main()
