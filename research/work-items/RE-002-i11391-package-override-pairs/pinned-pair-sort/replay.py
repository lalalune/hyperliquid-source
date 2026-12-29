"""RE-002 #11391. Static comparison only. Run from the repository root."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROWS = [
    (0x5d49530, 0x5d497e0, 0x5d4a3f0),
    (0x5dcbbe0, 0x5dcbd80, 0x5dcbe60),
    (0x5e27c00, 0x5e27da0, 0x5e27e80),
    (0x5e6e810, 0x5e6e9b0, 0x5e6ea90),
    (0x5e7af80, 0x5e7b120, 0x5e7b4e0),
    (0x5e9a8f0, 0x5e9aa90, 0x5e9abe0),
    (0x5f04f80, 0x5f05120, 0x5f053d0),
    (0x5f236d0, 0x5f23870, 0x5f239b0),
    (0x5f61700, 0x5f61a20, 0x5f62320),
]
NAMES = ('adjust_heap', 'insertion_sort', 'introsort_loop')


def digest(b):
    return hashlib.sha256(b).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True)


def calls(body, va):
    for off in (0x1e9, 0x23d, 0x27f):
        assert body[off] == 0xe8
        yield va + off + 5 + struct.unpack_from('<i', body, off + 1)[0]


def main(tmp):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    node = Path('artifacts/node/115/hl-node')
    b = node.read_bytes()
    assert digest(b) == SHA
    print('RE-002 #11391 Linux x86-64 #115', SHA)
    for tool in ('python3', 'g++', 'ld', 'objcopy', 'readelf'):
        print(run(tool, '--version').splitlines()[0])
    text = next(l.split() for l in run('readelf', '-SW', node).splitlines()
                if ' .text ' in l)
    bias = int(text[3], 16) - int(text[4], 16)
    assert bias == 4096
    fdes = {}
    for line in Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        start, end, _, section, fde, *_ = line.split()
        if section == '.text':
            fdes[int(start, 16)] = int(end, 16), fde
    targets = {}
    for row in ROWS:
        for va, size in zip(row, (413, 213, 680)):
            end, fde = fdes[va]
            assert end == va + size
            t = targets[va] = b[va-bias:end-bias]
            print('target', hex(va), hex(end), fde, digest(t))
        heap, _, loop = row
        assert list(calls(targets[loop], loop)) == [loop, heap, heap]
        print('calls', hex(loop), *(targets[loop][i:i+5].hex()
                                   for i in (0x1e9, 0x23d, 0x27f)))
    obj, script, elf, raw = [tmp / x for x in ('sort.o', 'layout.ld', 'linked', 'body')]
    for opt in ('-O2', '-O3'):
        run('g++', opt, '-std=c++17', '-fPIC', '-ffunction-sections',
            '-c', HERE / 'probe.cc', '-o', obj)
        print(opt, 'object', digest(obj.read_bytes()))
        counts = [0, 0, 0]
        for row in ROWS:
            script.write_text('SECTIONS {\n' + ''.join(
                f'.{name} {va:#x} : {{ *(.text._ZSt*__{name}*) }}\n'
                for name, va in zip(NAMES, row)) + '}\n', encoding="utf-8")
            run('ld', '-T', script, obj, '-o', elf)
            for i, (name, va) in enumerate(zip(NAMES, row)):
                run('objcopy', '-O', 'binary', '-j', '.' + name, elf, raw)
                data = raw.read_bytes()
                assert data
                target = targets[va]
                same = data == target
                counts[i] += same
                print(opt, hex(va), name, len(data), digest(data),
                      'raw' if same else 'extent' if len(data) != len(target) else 'different')
                if opt == '-O3':
                    assert same and data[:-1] != target
                    damaged = bytearray(data)
                    damaged[0x23e if i == 2 else -1] ^= 1
                    assert damaged != target
                    if i == 2:
                        assert list(calls(damaged, va)) != [va, row[0], row[0]]
                if row == ROWS[0]:
                    print('sample', opt, name, data.hex())
        assert counts == ([9, 9, 9] if opt == '-O3' else [0, 0, 9])
        print(opt, 'raw per family of nine', counts)
    print('27 truncations, 27 flips including 9 call changes rejected')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir='work') as directory:
        main(Path(directory))
