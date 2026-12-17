"""Cross the unsigned MessagePack widths for wei and nonce independently."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
driver = runpy.run_path(str(root / 'builder-fee-address/compare.py'))
elf, ref = driver['elf'], driver['ref']
body = 0x2408af0
driver['trace'](body)
key, name = elf.arm(34, b'tokenDelegate', body)
machine = ref.sa_machine(elf.image, elf.extents)
stream = ref.Stream('token-delegate-widths')
edges = [0, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32, 2**64-1]
lines, expected = [], []
for i, wei in enumerate(edges):
    for j, nonce in enumerate(edges):
        for bit in range(4):
            c = ref.sa_make_case(stream, body, 40*i + 4*j + bit)
            mode = 'map' if bit & 1 else 'array'
            st = bytearray(c['st'])
            st[32:40] = wei.to_bytes(8, 'little')
            st[40:48] = nonce.to_bytes(8, 'little')
            if i == 0:
                st[48:68] = j.to_bytes(20, 'big')
            st[68:70] = bytes([(i+j) % 4, bit >> 1])
            case = dict(c, st=bytes(st), tag=key, variant=name, tag_at=0, variant_at=len(key),
                        strs=(key + name).ljust(len(c['strs']), b'\0'), map=bit & 1, fault=None)
            got = ref.sa_run_case(machine, case)
            assert not got['stubs']
            assert ref.sa_compare(case, ref.sa_model(case), got) is None
            record = (134+34).to_bytes(8, 'little') + st[:70]
            for data in (record, record[:-1], record[:-2]+b'\4\0', record[:-1]+b'\2',
                         record[:7]+b'\1'+record[8:]):
                lines.append(f"{mode} {c['prefix'].hex()} {data.hex()} \n")
                expected.append(got['out'].hex() if data == record else 'rejected')
            if (i, j) in [(0, 0), (2, 9), (9, 3)]:
                print(mode, record.hex(), 'x86', got['out'].hex())
elf.packet = root / 'string-record-bodies'
with tempfile.TemporaryDirectory() as tmp:
    actual = subprocess.check_output([elf.compile_probe(tmp)], input=''.join(lines),
                                     text=True).splitlines()
assert len(actual) == len(expected)
for i, (a, b) in enumerate(zip(actual, expected)):
    assert a == b, (i, a, b)
print('x86/Rust matches', len(actual)-actual.count('rejected'), 'rejects', actual.count('rejected'),
      'SHA256 newline results', hashlib.sha256('\n'.join(actual).encode()).hexdigest())
