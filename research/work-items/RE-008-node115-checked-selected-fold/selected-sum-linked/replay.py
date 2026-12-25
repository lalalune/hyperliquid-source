"""MIT. Static relocation replay across the selected sum and its direct callees."""
from pathlib import Path
from hashlib import sha256
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / 'paired-iterator-relocations/replay.py'))
cmd, require, section, relocs, NODE, SHA = (prior[k] for k in
    ('cmd', 'require', 'section', 'relocs', 'NODE', 'SHA'))
MODULES = Path('research/work-items/RE-001-node115-foundation-quorum-caller/modules.rs')
BASE = Path('src/node115-base')
SUM, KEY, SEARCH = 0x43516d0, 0x37c5980, 0x4553fd0
MEM, PANIC = 0x64dfb50, 0x64df830
LOC = (0x646ebd8, 0x646aa60)


def build(folder, units):
    folder.mkdir()
    lib = folder / 'libnode115_base.rlib'
    cmd('rustc', '--edition=2024', '--crate-name', 'node115_base', '--crate-type', 'rlib',
        '-O', '-Coverflow-checks=yes', '-Crelocation-model=pie', f'-Ccodegen-units={units}',
        MODULES, '-o', lib)
    cmd('ar', 'x', lib, cwd=folder)
    obj = folder / 'combined'
    cmd('ld', '-r', *sorted(folder.glob('*.o')), '-o', obj)
    return obj


def symbols(obj):
    return {row[-1]: (row[3], int(row[0], 16), int(row[4], 16))
            for line in cmd('objdump', '-t', obj).splitlines()
            if len(row := line.split()) >= 6 and row[2] in ('F', 'O')}


def compare(obj, syms, blob, symbol, va, size, refs):
    sec, pos, length = syms[symbol]
    src = section(obj, sec)
    require((pos, length, len(src)) == (0, size, size), 'extent')
    dst = blob[va-4096:va-4096+size]
    rows = relocs(obj, sec)
    require(len(rows) == len(refs), 'edge count')
    fixed = bytearray(src)
    fields = set()
    print(hex(va), symbol, 'target', dst.hex() + '\nsource', src.hex())
    for (offset, kind, expr), (expected, target) in zip(rows, refs):
        off = int(offset, 16)
        name, addend = expr.split('-')
        require(name == expected and int(addend, 16) == 4, 'symbol or addend')
        mode = 'PC32' if target in LOC else 'GOTPCREL' if target in (MEM, PANIC) else 'PLT32'
        require(kind == 'R_X86_64_' + mode and src[off:off+4] == bytes(4), 'relocation')
        fixed[off:off+4] = struct.pack('<i', target - (va+off+4))
        fields.update(range(off, off+4))
        print(hex(va+off), kind, expr, hex(target), fixed[off:off+4].hex())
    require(len(fields) == 4*len(refs) and fixed == dst, 'resolved body')
    print('raw', sum(x == y for x, y in zip(src, dst)), 'outside', size-len(fields),
          'resolved', size, '/', size)
    for i in [0, *[int(row[0], 16) for row in rows]]:
        damaged = bytearray(dst)
        damaged[i] ^= 1
        require(fixed != damaged, 'surviving bit flip')
        print('rejected xor 1', hex(va+i))
    return rows


def replay():
    blob = NODE.read_bytes()
    require(sha256(blob).hexdigest() == SHA, 'digest')
    print('node115', SHA)
    for tool in ['rustc', 'ld', 'objdump', 'python3']:
        print(cmd(tool, '--version').splitlines()[0])
    for path in [MODULES, BASE/'src/l1_map.rs', BASE/'src/quorum_policy.rs', BASE/'tests/quorum_policy.rs']:
        print(path, sha256(path.read_bytes()).hexdigest())
    frames = cmd('readelf', '-wf', NODE).splitlines()
    for start, size in [(SUM, 434), (KEY, 534), (SEARCH, 459), (0x422e280, 387)]:
        line, = [l for l in frames if f'pc={start:016x}..{start+size:016x}' in l]
        print(line)
    call = blob[0x422d290:0x422d295]
    require(call == b'\xe8' + struct.pack('<i', SUM-0x422e295), 'incoming')
    print('0x422e290', call.hex(), hex(SUM))
    dynamic = cmd('readelf', '-Wr', NODE).splitlines()
    for slot, value in [(MEM, 'memcmp@GLIBC_2.2.5 + 0'), (PANIC, '1680c10'),
                        (LOC[0], '43a956'), (LOC[1], '43a956')]:
        line, = [l for l in dynamic if l.startswith(f'{slot:016x} ')]
        require(line.rstrip().endswith(value) and
                ('GLOB_DAT' if slot == MEM else 'RELATIVE') in line, 'dynamic')
        print(line)
    with tempfile.TemporaryDirectory(dir='work') as temp:
        root = Path(temp).resolve()
        obj, second, neg = [build(root/name, units) for name, units in zip('abc', (4, 4, 16))]
        require(obj.read_bytes() == second.read_bytes(), 'repeat')
        print('two equal ld -r objects', sha256(obj.read_bytes()).hexdigest())
        syms = symbols(obj)
        fold, = [s for s in syms if '12selected_sum17h' in s]
        search, = [s for s in syms if '16binary_search_by17h' in s]
        key, = [s for s in syms if 'map..Iter' in s and '4next' in s and syms[s][2] == 534]
        wrong, = [s for s in syms if 'map..Iter' in s and '4next' in s and syms[s][2] == 532]
        old, = [v[2] for s, v in symbols(neg).items() if 'map..Iter' in s and '4next' in s and v[2] == 502]
        print('16 CGUs rejected key extent', old)
        mem = ('memcmp', MEM)
        rows = compare(obj, syms, blob, fold, SUM, 434, [(key, KEY)]*2 + [mem, (search, SEARCH)])
        require(wrong != rows[0][2].split('-')[0], 'row confused with key')
        compare(obj, syms, blob, search, SEARCH, 459, [mem]*5)
        refs = []
        for i, addr in zip((2, 1), LOC):
            name, = [s for s in syms if f'.{i}.llvm.' in s and syms[s][2] == 24
                     and section(obj, syms[s][0]) == blob[addr-8192:addr-8192+24]]
            sec, off, n = syms[name]
            (offset, kind, file), = relocs(obj, sec)
            require((off, int(offset, 16), kind) == (0, 0, 'R_X86_64_64'), 'location')
            strings, start, length = syms[file]
            path = section(obj, strings)[start:start+95]
            require(path == blob[0x43a956:0x43a956+95] and path.endswith(b'navigate.rs'), 'filename')
            print(hex(addr), section(obj, sec).hex(), path.decode())
            refs += [(name, addr), ('_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed', PANIC)]
        compare(obj, syms, blob, key, KEY, 534, refs)
        tests = root / 'tests'
        cmd('rustc', '--edition=2024', '--test', '-O', BASE/'tests/quorum_policy.rs',
            '--extern', f'node115_base={obj.parent}/libnode115_base.rlib', '-o', tests)
        print(cmd(tests, '--test-threads=1').split('finished in')[0].rstrip())
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, 'final digest')


if __name__ == '__main__':
    replay()
