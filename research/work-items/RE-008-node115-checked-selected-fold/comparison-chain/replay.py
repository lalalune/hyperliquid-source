"""MIT. Bind the two quorum folds and their three callees in one Rust build."""
from hashlib import sha256
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import struct

HERE = Path(__file__).resolve().parent
old = run_path(str(HERE.parent / 'selected-sum-linked/replay.py'))
cmd, require, symbols, compare, section, relocs, NODE, SHA, MODULES, BASE = (
    old[k] for k in 'cmd require symbols compare section relocs NODE SHA MODULES BASE'.split())
CMP, ROW = 0x422e280, 0x37c4430
SUM, KEY, SEARCH, LOC, MEM, PANIC = (old[k] for k in 'SUM KEY SEARCH LOC MEM PANIC'.split())


def build(folder, limit):
    folder.mkdir()
    lib = folder / 'libnode115_base.rlib'
    cmd('rustc', '--edition=2024', '--crate-name', 'node115_base', '--crate-type=rlib',
        '-O', '-Coverflow-checks=yes', '-Crelocation-model=pie', '-Ccodegen-units=4',
        *(['-Cllvm-args=-import-instr-limit=60'] if limit else []), MODULES, '-o', lib)
    cmd('ar', 'x', lib, cwd=folder)
    cmd('ld', '-r', *sorted(folder.glob('*.o')), '-o', folder/'combined')
    return folder/'combined'


def verify(obj, blob):
    syms = symbols(obj)

    def find(pattern, size):
        name, = [s for s in syms if pattern in s and syms[s][2] == size]
        return name

    cmp = find('15compare_weights17h', 387)
    fold = find('12selected_sum17h', 434)
    row, key = [find('map..Iter', size) for size in (532, 534)]
    search = find('16binary_search_by17h', 459)
    require(syms[fold][0] == '.text.' + fold, 'local section')
    edges = [(syms[fold][0], SUM), (row, ROW)]
    compare(obj, syms, blob, cmp, CMP, 387, edges)
    mem = ('memcmp', MEM)
    compare(obj, syms, blob, fold, SUM, 434, [(key, KEY)]*2 + [mem, (search, SEARCH)])
    compare(obj, syms, blob, search, SEARCH, 459, [mem]*5)
    refs = []
    for (offset, kind, expr), addr in zip(relocs(obj, syms[row][0])[::2], LOC, strict=True):
        name = expr.split('-')[0]
        record = section(obj, name)
        require(record == blob[addr-8192:addr-8192+24], 'Location')
        (pos, typ, file), = relocs(obj, name)
        require(int(pos, 16) == 0 and typ == 'R_X86_64_64', 'pointer')
        pool, _, addend = file.partition("+")
        start = int(addend or "0", 16)
        path = section(obj, pool)[start:start+95]
        require(path == blob[0x43a956:0x43a956+95] and path.endswith(b'navigate.rs'), 'path')
        print(hex(addr), record.hex(), path.decode())
        refs.extend([(name, addr), ('_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed', PANIC)])
    for name, va, n in [(row, ROW, 532), (key, KEY, 534)]:
        compare(obj, syms, blob, name, va, n, refs)
    try:
        compare(obj, syms, blob, cmp, CMP, 387, [edges[0], (key, KEY)])
    except ValueError as e:
        require(str(e) == 'symbol or addend', 'unexpected control')
        print('rejected key iterator substituted for rows')
    else:
        raise ValueError('wrong edge accepted')


def main():
    blob = NODE.read_bytes()
    require(sha256(blob).hexdigest() == SHA, 'target')
    print('RE-008 #3926 Linux x86-64 #115', SHA)
    for tool in 'rustc ar ld objdump readelf python3'.split():
        print(cmd(tool, '--version').splitlines()[0])
    for p in (MODULES, BASE/'src/l1_map.rs', BASE/'src/quorum_policy.rs', BASE/'tests/quorum_policy.rs'):
        print(p, sha256(p.read_bytes()).hexdigest())
    frames = cmd('readelf', '-wf', NODE).splitlines()
    for va, n in [(CMP, 387), (SUM, 434), (ROW, 532), (KEY, 534), (SEARCH, 459), (0x3bcad50, 304)]:
        line, = [l for l in frames if f'pc={va:016x}..{va+n:016x}' in l]
        print(line)
    call = blob[0x3bc9e73:0x3bc9e78]
    require(call == b'\xe8' + struct.pack('<i', CMP-0x3bcae78), 'caller')
    print('0x3bcae73', call.hex(), hex(CMP))
    dynamic = cmd('readelf', '-Wr', NODE).splitlines()
    for va, value in [(MEM, 'memcmp@GLIBC_2.2.5 + 0'), (PANIC, '1680c10'),
                      (LOC[0], '43a956'), (LOC[1], '43a956')]:
        line, = [l for l in dynamic if l.startswith(f'{va:016x} ')]
        require(line.rstrip().endswith(value) and
                ('GLOB_DAT' if va == MEM else 'RELATIVE') in line, 'dynamic')
        print(line)
    with TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp).resolve()
        obj = build(root/'a', True)
        require(obj.read_bytes() == build(root/'b', True).read_bytes(), 'repeat')
        print('two identical objects', sha256(obj.read_bytes()).hexdigest())
        baseline = symbols(build(root/'c', False))
        sizes = [v[2] for k, v in baseline.items() if '15compare_weights17h' in k]
        require(sizes == [685], 'baseline')
        print('default comparison rejected', sizes)
        verify(obj, blob)
        cmd('rustc', '--edition=2024', '--test', '-O', BASE/'tests/quorum_policy.rs',
            '--extern', f'node115_base={obj.parent}/libnode115_base.rlib', '-o', root/'tests')
        print(cmd(root/'tests', '--test-threads=1').split('finished in')[0].rstrip())
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, 'final digest')


if __name__ == '__main__':
    main()
