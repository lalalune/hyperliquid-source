"""MIT. Joint #115 quorum caller and two-fold comparison from the repo root."""
from pathlib import Path
from hashlib import sha256
from runpy import run_path
from tempfile import TemporaryDirectory
import struct

HERE = Path(__file__).resolve().parent
prior = run_path(str(HERE.parent / 'comparison-chain/replay.py'))
cmd, require, symbols, section, relocs, compare, NODE, SHA, BASE = (
    prior[k] for k in 'cmd require symbols section relocs compare NODE SHA BASE'.split())
ROOT = HERE.relative_to(Path.cwd())/'root.rs'
CALLER = ROOT.parent/'../../RE-001-node115-foundation-quorum-caller/caller.rs'
TOP, SITE = 0x3bcad50, 0x6475bd8
CMP, SUM, ROW, KEY, SEARCH, MEM, PANIC, LOC = (
    prior[k] for k in 'CMP SUM ROW KEY SEARCH MEM PANIC LOC'.split())


def build(folder, units):
    folder.mkdir()
    lib = folder/'libnode115_base.rlib'
    cmd('rustc', '--edition=2024', '--crate-name=node115_base', '--crate-type=rlib',
        '-O', '-Coverflow-checks=yes', '-Crelocation-model=pie', f'-Ccodegen-units={units}',
        '-Cllvm-args=-import-instr-limit=60', ROOT, '-o', lib)
    cmd('ar', 'x', lib, cwd=folder)
    cmd('ld', '-r', *sorted(folder.glob('*.o')), '-o', folder/'combined')
    return folder/'combined'


def location(obj, name):
    raw = section(obj, name)
    zero, size, line, col = struct.unpack('<QQII', raw)
    (offset, mode, ref), = relocs(obj, name)
    require((zero, int(offset, 16), mode) == (0, 0, 'R_X86_64_64'), 'location pointer')
    pool, _, addend = ref.partition('+')
    start = int(addend or '0', 16)
    path = section(obj, pool)[start:start+size]
    print(name, raw.hex(), ref, path.decode(), line, col)
    return path, line, col


def check(obj, blob):
    syms = symbols(obj)

    def find(part, size):
        sym, = [k for k, (_, pos, n) in syms.items() if part in k and pos == 0 and n == size]
        return sym

    top = find('34selected_weight_exceeds_two_thirds17h', 304)
    cmp = find('15compare_weights17h', 387)
    fold = find('12selected_sum17h', 434)
    search = find('16binary_search_by17h', 459)
    key, row = [find('map..Iter', n) for n in (534, 532)]
    sec = syms[top][0]
    src = section(obj, sec)
    dst = blob[TOP-4096:TOP-4096+304]
    print(hex(TOP), top, 'target', dst.hex(), 'source', src.hex())
    fixed = bytearray(src)
    for (offset, typ, expr), (off, kind, va) in zip(relocs(obj, sec),
            [(279, 'PC32', SITE), (292, 'PLT32', CMP)], strict=True):
        name, add = expr.split('-')
        require((int(offset, 16), typ, int(add, 16), src[off:off+4]) ==
                (off, 'R_X86_64_'+kind, 4, bytes(4)), 'caller relocation')
        if va == SITE:
            path, line, col = location(obj, name)
            require((path, line, col) == (str(CALLER).encode(), 38, 5), 'source site')
            data = blob[SITE-8192:SITE-8192+24]
            target_path = blob[0x449efc:0x449efc+25]
            print(hex(SITE), data.hex(), target_path.decode())
            require(data == struct.pack('<QQII', 0, 25, 72, 9) and
                    target_path == b'base/src/quorum_policy.rs', 'target site')
        else:
            require(name == cmp, 'caller edge')
        fixed[off:off+4] = struct.pack('<i', va-TOP-off-4)
        print(hex(TOP+off), typ, expr, hex(va), fixed[off:off+4].hex())
    require(fixed == dst, 'outer body')
    print('raw', sum(a == b for a, b in zip(src, dst)), 'outside 296 resolved 304 / 304')
    for i in (0, 279, 292):
        bad = bytearray(dst)
        bad[i] ^= 1
        require(fixed != bad, 'caller corruption')
        print('rejected xor 1', hex(TOP+i))
    compare(obj, syms, blob, cmp, CMP, 387, [(fold, SUM), (row, ROW)])
    mem = ('memcmp', MEM)
    compare(obj, syms, blob, fold, SUM, 434, [(key, KEY)]*2 + [mem, (search, SEARCH)])
    compare(obj, syms, blob, search, SEARCH, 459, [mem]*5)
    refs = []
    for (_, _, expr), va in zip(relocs(obj, syms[row][0])[::2], LOC, strict=True):
        name = expr.split('-')[0]
        require(section(obj, name) == blob[va-8192:va-8192+24], 'iterator site')
        require(location(obj, name)[0] == blob[0x43a956:0x43a956+95], 'iterator file')
        refs.extend([(name, va), ('_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed', PANIC)])
    compare(obj, syms, blob, row, ROW, 532, refs)
    compare(obj, syms, blob, key, KEY, 534, refs)


def main():
    blob = NODE.read_bytes()
    require(sha256(blob).hexdigest() == SHA, 'target')
    print('RE-008 #3926 Linux x86-64 #115', SHA)
    for tool in 'rustc ar ld objdump readelf python3'.split():
        print(cmd(tool, '--version').splitlines()[0])
    for p in (ROOT, CALLER, BASE/'src/l1_map.rs', BASE/'tests/quorum_policy.rs'):
        print(p, sha256(p.read_bytes()).hexdigest())
    frames = cmd('readelf', '-wf', NODE).splitlines()
    for va, n in [(TOP, 304), (CMP, 387), (SUM, 434), (ROW, 532), (KEY, 534), (SEARCH, 459)]:
        line, = [l for l in frames if f'pc={va:016x}..{va+n:016x}' in l]
        print(line)
    pc = 0x36875bc
    call = blob[pc-4096:pc-4096+5]
    require(call == b'\xe8' + struct.pack('<i', TOP-pc-5), 'parent')
    print(hex(pc), call.hex(), hex(TOP))
    dynamic = cmd('readelf', '-Wr', NODE).splitlines()
    for va, value in [(SITE, '449efc'), (MEM, 'memcmp@GLIBC_2.2.5 + 0'), (PANIC, '1680c10'),
                      (LOC[0], '43a956'), (LOC[1], '43a956')]:
        line, = [l for l in dynamic if l.startswith(f'{va:016x} ')]
        require(line.rstrip().endswith(value) and
                ('GLOB_DAT' if va == MEM else 'RELATIVE') in line, 'dynamic')
        print(line)
    with TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp).resolve()
        obj = build(root/'a', 5)
        require(obj.read_bytes() == build(root/'b', 5).read_bytes(), 'repeat')
        print('two identical objects', sha256(obj.read_bytes()).hexdigest())
        baseline = symbols(build(root/'c', 4))
        sizes = [v[2] for k, v in baseline.items() if '12selected_sum17h' in k]
        require(sizes == [654], 'baseline')
        print('four-unit selected sum rejected', sizes)
        check(obj, blob)
        cmd('rustc', '--edition=2024', '--test', '-O', BASE/'tests/quorum_policy.rs',
            '--extern', f'node115_base={obj.parent}/libnode115_base.rlib', '-o', root/'tests')
        print(cmd(root/'tests', '--test-threads=1').split('finished in')[0].rstrip())
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, 'final digest')


if __name__ == '__main__':
    main()
