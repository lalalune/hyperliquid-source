"""Offline RE-002 #11391. Run from repository root with Python assertions on."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

packet = Path(__file__).resolve().parent
node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
digest = hashlib.sha256(image).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('#115', digest)


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def target(va, size):
    return image[va-4096:va-4096+size]


for tool in ('g++', 'objdump', 'objcopy', 'readelf'):
    print(run(tool, '--version').splitlines()[0])
for header in ('basic_string.tcc', 'stl_vector.h'):
    print(run('sha256sum', '/usr/include/c++/13/bits/' + header))

imports = {
    'memcpy@GLIBC_2.14': 0x63f0a60,
    '__stack_chk_fail@GLIBC_2.4': 0x63f0d70,
    '_ZdlPvm@CXXABI_1.3.9': 0x63f0d80,
    '_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_createERmm@GLIBCXX_3.4.21': 0x63f0e10,
}
plt = {}
slots = {int(r.split()[0], 16): r for r in run('readelf', '-Wr', node).splitlines()
         if 'R_X86_64_JUMP_SLOT' in r}
for name, va in imports.items():
    stub = target(va, 6)
    assert stub[:2] == b'\xff\x25'
    slot = va + 6 + int.from_bytes(stub[2:], 'little', signed=True)
    assert slots[slot].split()[4:] == [name, '+', '0']
    plt[name.split('@')[0]] = va
    print(hex(va), stub.hex(), slots[slot])

frames = {int(row.split()[0], 16): row for row in
          Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]}
records = json.loads((packet.parent / 'linked-comparison.json').read_text(encoding="utf-8"))['records']
windows = {}
for r in records:
    sym = r['builds'][0]['symbol']
    if '12_M_construct' not in sym and r['start'] != 0x5d35c30:
        continue
    va = r['start']
    f = frames[va].split()
    assert int(f[1], 16) == r['end'] and f[3] == '.text' and int(f[4], 16) == r['fde']
    body = target(va, int(f[2]))
    assert hashlib.sha256(body).hexdigest() == r['sha256']
    print(r['id'], r['builds'][0]['unit'], frames[va], body.hex())
    windows.setdefault(sym, []).append((va, body))
assert sorted(map(len, windows.values())) == [1, 2, 30]


def compare(root, flag):
    obj, raw = root / 'probe.o', root / 'code'
    run('g++', '-std=c++17', '-O3', '-fPIC', '-ffunction-sections',
        '-fno-inline-functions', '-fno-inline-small-functions',
        *flag.split(), '-c', packet / 'probe.cc', '-o', obj)
    hits = total = edges = 0
    for sym, rows in windows.items():
        section = '.text.' + sym
        run('objcopy', '-O', 'binary', '-j', section, obj, raw)
        code = raw.read_bytes()
        relocs = []
        for line in run('objdump', '-r', '-j', section, obj).splitlines():
            if 'R_X86_64_' in line:
                off, kind, expr = line.split()
                name, addend = expr.split('-')
                assert kind == 'R_X86_64_PLT32' and int(addend, 16) == 4
                relocs.append((int(off, 16), plt[name]))
        assert relocs
        print(flag or 'default', sym, len(code), code.hex(), relocs)
        for va, body in rows:
            linked = bytearray(code)
            for off, dest in relocs:
                assert linked[off-1] in (0xe8, 0xe9)
                linked[off:off+4] = (dest-va-off-4).to_bytes(4, 'little', signed=True)
            if linked == body:
                hits += 1
                total += len(body)
                for off, dest in relocs:
                    shifted = linked.copy()
                    shifted[off:off+4] = (dest+16-va-off-4).to_bytes(4, 'little', signed=True)
                    assert shifted != body
                    edges += 1
            else:
                assert len(code) != len(body)
    print(flag or 'default', 'exact FDEs', hits, '/33 bytes', total,
          '/5333 rejected shifted edges', edges)
    return hits, total, edges


with tempfile.TemporaryDirectory(dir='work') as tmp:
    for mode in ('', '-fstack-protector-strong', '-fstack-protector-all',
                 '-fstack-protector', '-fno-stack-protector', '-fstack-protector-explicit'):
        expected = (33, 5333, 98)
        if mode.endswith('-all'):
            expected = (32, 5216, 96)
        elif mode and not mode.endswith('-strong'):
            expected = (1, 117, 2)
        assert compare(Path(tmp), mode) == expected
