"""MIT. Static #115 selected and total weight iterator comparison. Run at repo root."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
GOT = 0x64df830
LOC = (0x646ebd8, 0x646aa60)
CASES = [('stake', 0x37c4430, 532, [0x422e363]),
         ('selected', 0x37c5980, 534, [0x43516e7, 0x4351727])]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def cmd(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True)


def build(folder, units):
    cmd('rustc', '-O', '-C', f'codegen-units={units}', '--crate-type', 'rlib',
        HERE / 'iter.rs', '-o', 'libiter.rlib', cwd=folder)
    cmd('ar', 'x', 'libiter.rlib', cwd=folder)
    obj, = [o for o in sorted(Path(folder).glob('*.o')) if ' T stake_next' in cmd('nm', o)]
    return obj


def section(obj, name):
    path = obj.parent / 'part'
    cmd('objcopy', '--dump-section', f'{name}={path}', obj, obj.parent / 'copy.o')
    return path.read_bytes()


def relocs(obj, name):
    lines = cmd('objdump', '-r', '-j', name, obj).splitlines()
    return [line.split() for line in lines if re.match('^[0-9a-f]{16} ', line)]


def compare(obj, name, va, size, calls, blob, damaged=None):
    section_name = '.text.' + name + '_next'
    src = section(obj, section_name)
    target = blob[va-4096:va-4096+size]
    require(len(src) == size, 'extent')
    for pc in calls:
        call = blob[pc-4096:pc-4096+5]
        require(call[0] == 232 and pc+5+int.from_bytes(call[1:], 'little', signed=True) == va,
                'caller')
        if not damaged:
            print(hex(pc), call.hex(), '->', hex(va))
    rows = relocs(obj, section_name)
    require(len(rows) == 4, 'relocation count')
    fields = set()
    for i, (offset, kind, expr) in enumerate(rows):
        off = int(offset, 16)
        symbol, addend = expr.split('-')
        require(int(addend, 16) == 4 and src[off:off+4] == bytes(4), 'addend')
        if i % 2:
            require(kind == 'R_X86_64_GOTPCREL' and symbol.endswith('13unwrap_failed'), 'callee')
            dest = GOT
        else:
            require(kind == 'R_X86_64_PC32', 'location reference')
            dest = LOC[i//2]
            data = section(obj, symbol)
            require(len(data) == 24 and data == blob[dest-8192:dest-8192+24], 'location')
            require(relocs(obj, symbol) == [['0'*16, 'R_X86_64_64', '.rodata.str1.1']], 'file pointer')
            path = section(obj, '.rodata.str1.1')[:struct.unpack_from('<Q', data, 8)[0]]
            require(path.endswith(b'/btree/navigate.rs') and path == blob[0x43a956:0x43a956+95], 'file')
            if not damaged:
                print(hex(dest), data.hex(), path.decode())
        require(struct.pack('<i', dest-4-(va+off)) == target[off:off+4], 'displacement')
        fields.update(range(off, off+4))
        if not damaged:
            print(offset, kind, expr, '->', hex(dest), target[off:off+4].hex())
    diff = {j for j in range(size) if src[j] != target[j]}
    require(len(fields) == 16 and diff <= fields, 'body')
    if not damaged:
        print(name, 'target', target.hex() + '\nobject', src.hex())
        print('raw', size-len(diff), 'outside', size-len(fields), 'resolved', size, '/', size)


def replay():
    blob = NODE.read_bytes()
    require(sha256(blob).hexdigest() == SHA, 'digest')
    print('RE-008 #3926 node115', SHA)
    for tool in ['rustc', 'objdump', 'readelf', 'ar', 'python3']:
        print(cmd(tool, '--version').splitlines()[0])
    print('iter.rs', sha256((HERE / 'iter.rs').read_bytes()).hexdigest())
    frames = cmd('readelf', '-wf', NODE)
    for start, end in [(a, a+n) for _, a, n, _ in CASES] + [
            (0x422e280, 0x422e403), (0x43516d0, 0x4351882), (0x1680c10, 0x1680c29)]:
        line, = [l for l in frames.splitlines() if f'pc={start:016x}..{end:016x}' in l]
        print(line)
    for slot, dest in [(GOT, 0x1680c10), (LOC[0], 0x43a956), (LOC[1], 0x43a956)]:
        entries = [(t, d) for a, t, d in struct.iter_unpack('<QQq', blob[0x6be8:0x6be8+0x163cc8]) if a == slot]
        require(entries == [(8, dest)], 'RELATIVE')
        print(hex(slot), 'R_X86_64_RELATIVE', hex(dest))
    with tempfile.TemporaryDirectory(dir='work') as temp:
        folders = [Path(temp).resolve() / x for x in 'abc']
        for f in folders:
            f.mkdir()
        a, b, neg = [build(f, n) for f, n in zip(folders, (2, 2, 1))]
        require(a.read_bytes() == b.read_bytes(), 'rebuild')
        print('two equal objects', sha256(a.read_bytes()).hexdigest())
        for case in CASES:
            name, va, size, calls = case
            short = len(section(neg, '.text.' + name + '_next'))
            require(short != size, 'one CGU control')
            print(name, 'one CGU rejected', short)
            compare(a, *case, blob)
            for pc, why in [(va-4096, 'body'), (va-4096+size-6, 'displacement'),
                            (calls[0]-4095, 'caller'), (LOC[0]-8192+16, 'location'),
                            (0x43a956, 'file')]:
                altered = bytearray(blob)
                altered[pc] ^= 1
                try:
                    compare(a, *case, altered, why)
                except ValueError as exc:
                    require(str(exc) == why, 'wrong rejection')
                    print('rejected file offset', hex(pc), why)
                else:
                    raise ValueError('mutation survived')
    require(sha256(NODE.read_bytes()).hexdigest() == SHA, 'final digest')


if __name__ == '__main__':
    replay()
