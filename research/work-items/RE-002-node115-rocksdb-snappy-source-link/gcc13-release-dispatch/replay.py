"""RE-002 #11391. Compile and inspect only. Run from repository root."""
import hashlib
import subprocess
import tempfile
from pathlib import Path

packet = Path(__file__).resolve().parent
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = node.read_bytes()
assert hashlib.sha256(image).hexdigest() == digest
print('#115', digest)


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def check_slot(path, slot):
    entries = run('readelf', '-Wr', path).splitlines()
    row, = [r for r in entries if r.startswith(f'{slot:016x} ')]
    assert row.split()[2:] == ['R_X86_64_GLOB_DAT', '0000000000000000',
                               '__libc_single_threaded@GLIBC_2.32', '+', '0']
    print(row)


lld = Path(run('rustc', '--print', 'sysroot')) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
print(run('g++', '--version').splitlines()[0], run(lld, '-flavor', 'gnu', '--version'),
      run('readelf', '--version').splitlines()[0])
check_slot(node, 0x64ed290)
frames = Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()
bodies = [(0x5d35070, 76), (0x5d350c0, 133)]
for va, size in bodies:
    row, = [r for r in frames if r.startswith(f'{va:#x}\t{va+size:#x}\t{size}\t.text\t')]
    print(row, image[va-4096:va-4096+size].hex())
for pc in (0x5ff6b74, 0x5ff6bf7):
    call = image[pc-4096:pc-4091]
    assert call[0] == 232 and pc + 5 + int.from_bytes(call[1:], 'little', signed=True) == bodies[1][0]
    print(hex(pc), call.hex(), '-> 0x5d350c0')


def compare(directory, flags, shift=0):
    obj, elf, raw = [directory / s for s in ('probe.o', 'link', 'text')]
    print(flags, 'GOT shift', shift)
    run('g++', '-std=c++17', '-fPIC', '-ffunction-sections', '-fdata-sections',
        *flags.split(), '-c', packet / 'probe.cc', '-o', obj)
    sections = [r for r in run('nm', '-S', obj).splitlines() if '_M_release' in r]
    sizes = sorted(int(r.split()[1], 16) for r in sections)
    print('object sizes', sizes)
    if sizes != [76, 133]:
        return None
    script = directory / 'layout.ld'
    script.write_text((packet / 'layout.ld').read_text(encoding="utf-8").replace('0x64ed290', hex(0x64ed290 + shift)), encoding="utf-8")
    run(lld, '-flavor', 'gnu', '-pie', '--gc-sections', '-u', 'release', '-e', '0',
        '-T', script, obj, '/lib/x86_64-linux-gnu/libc.so.6', '-o', elf)
    check_slot(elf, 0x64ed290 + shift)
    run('objcopy', '-O', 'binary', '-j', '.text', elf, raw)
    code = raw.read_bytes()
    assert len(code) == 213
    diff = []
    for va, size in bodies:
        offset = va - bodies[0][0]
        body = code[offset:offset+size]
        print(hex(va), body.hex())
        diff.extend(va+i for i, b in enumerate(body) if b != image[va-4096+i])
    print('different VAs', list(map(hex, diff)))
    return diff


with tempfile.TemporaryDirectory(dir='work') as tmp:
    root = Path(tmp)
    assert compare(root, '-O3') is None
    for options in ['-O3 -DSECOND', '-O2 -DSECOND', '-O3 -fno-devirtualize-speculatively']:
        assert compare(root, options) == []
    assert compare(root, '-O3 -DSECOND', 8) == [0x5d35081, 0x5d350da]
