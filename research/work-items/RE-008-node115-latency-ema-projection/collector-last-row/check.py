"""Offline comparison from the repository root. Only authored Rust is compiled."""
import hashlib
from pathlib import Path
import platform
import re
import struct
import subprocess
import tempfile

import capstone

NODE = Path('artifacts/node/115/hl-node')
SRC = Path('src/node115-latency-ema-projection/lib.rs')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True)


def target(start, end, calls):
    assert __debug__
    data = NODE.read_bytes()
    assert digest(data) == SHA
    print('RE-001 #3906 node115', SHA, platform.machine(), platform.system(),
          platform.python_version(), 'capstone', capstone.__version__)
    for tool in ('rustc', 'objdump', 'objcopy', 'readelf'):
        print(run(tool, '--version').splitlines()[0])
    section = next(l for l in run('readelf', '-SW', NODE).splitlines() if ' .text ' in l)
    print(section)
    assert section.split()[3:6] == ['0000000001419300', '1418300', '4fd7700']
    def read(a, b):
        assert 0x1419300 <= a < b <= 0x63f0a00
        return data[a-4096:b-4096]

    sites = [i for m in re.finditer(b'[\xe8\xe9]', read(0x1419300, 0x63f0a00))
             if (i := m.start()+0x1419300)+5+struct.unpack_from('<i', data, i-4095)[0] == start]
    assert sites == calls
    pending = {start, *sites}
    with subprocess.Popen(['readelf', '-wf', NODE], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if ' FDE ' not in line:
                continue
            a, b = [int(v, 16) for v in line.split('pc=')[1].split('..')]
            points = {v for v in pending if a <= v < b}
            if not points:
                continue
            print(line.strip())
            ins = list(MD.disasm(read(a, b), a))
            assert ins[-1].address + ins[-1].size == b
            if start in points:
                assert (a, b) == (start, end)
            for op in ins:
                if op.address in sites:
                    assert op.mnemonic == 'call' and int(op.op_str, 16) == start
                    pending.remove(op.address)
                if a == start or any(-16 <= op.address-x <= 25 for x in points):
                    print(hex(op.address), op.bytes.hex(), op.mnemonic + (" " + op.op_str if op.op_str else ""))
            if a == start:
                pending.remove(start)
        assert proc.wait() == 0
    assert not pending
    body = read(start, end)
    print('target', len(body), digest(body))
    return body


def build(name, panic='abort'):
    with tempfile.TemporaryDirectory() as tmp:
        obj, out = Path(tmp)/'unit.o', Path(tmp)/'code'
        flags = ['rustc', '--edition=2021', '--crate-type=lib', '-O', '-Cpanic='+panic,
                 '--emit=obj', str(SRC)]
        print(*flags)
        run(*flags, '-o', obj)
        sec, = [l.split()[1] for l in run('objdump', '-h', obj).splitlines()
                if '.text.' in l and name in l]
        rel = run('objdump', '-r', '-j', sec, obj).split('file format')[-1].strip()
        print(rel)
        run('objcopy', '-O', 'binary', '-j', sec, obj, out)
        body = out.read_bytes()
        print('source', len(body), digest(body), body.hex())
        return body, rel


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    raw = target(0x5b2e730, 0x5b2e868, [0x4d54261, 0x4d55bb8])
    assert digest(raw) == 'b0da65b42a0b5f1bea941c34249f63d6cfea9f27fb6ac0cf4e6c81290af3fbe4'
    body, rel = build('compact_adjacent')
    assert (body, rel) == build('compact_adjacent')
    assert 'RELOCATION RECORDS' not in rel and body == raw
    other, _ = build('compact_adjacent', 'unwind')
    assert other != raw
    print('unwind mismatch offsets', [i for i,(x,y) in enumerate(zip(raw, other)) if x != y])
    for i in range(len(body)):
        damaged = bytearray(body)
        damaged[i] ^= 1
        assert damaged != raw
    print('raw-equal 312/312, rejected 312 single-bit changes')
