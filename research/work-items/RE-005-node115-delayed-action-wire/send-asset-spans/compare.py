"""Compare all six descriptor positions with the actual amount helper enabled."""
import hashlib
import runpy
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
driver = runpy.run_path(str(root / 'builder-fee-address/compare.py'))
elf, ref = driver['elf'], driver['ref']
body = 0x2407270
driver['trace'](body)
driver['dump'](0x24599a0)
key, name = elf.arm(69, b'sendAsset', body)
machine = ref.sa_machine(elf.image, elf.extents)
stream = ref.Stream('send-asset-spans')
lines, expected = [], []
edges = [0, 1, 31, 32, 255, 256, 257]
for k in range(168):
    c = ref.fl_make_case(stream, body, k)
    st = bytearray(c['st'])
    pool = bytearray(key + name)
    for i in range(6):
        n = edges[(k//2+i) % len(edges)]
        val = bytes([65+i])*n
        for j, word in enumerate((n, ref.STR_AT+len(pool), n)):
            ref.put(st, 24*i+8*j, 8, word)
        pool.extend(val)
    st[184] = k//2 % 4
    case = dict(c, map=k%2, st=bytes(st), tag=key, variant=name, tag_at=0,
                variant_at=len(key), strs=bytes(pool).ljust(len(c['strs']), b'\0'), fault=None)
    got = ref.sa_run_case(machine, case)
    assert not got['stubs']
    assert ref.sa_compare(case, ref.sa_model(case), got) is None
    mode = 'map' if k%2 else 'array'
    record = (203).to_bytes(8,'little') + st[:185]
    invalid = [record[:-1], record[:-1]+b'\4', record[:7]+b'\1'+record[8:]]
    for i in range(6):
        at = 24*(i+1)
        invalid.append(record[:at]+(len(pool)+1).to_bytes(8,'little')+record[at+8:])
    for data in [record, *invalid]:
        lines.append(f"{mode} {c['prefix'].hex()} {data.hex()} {pool.hex()}\n")
        expected.append(got['out'].hex() if data == record else 'rejected')
    if k < 2:
        print(mode, record.hex(), got['out'].hex())
elf.packet = root / 'string-record-bodies'
with tempfile.TemporaryDirectory() as tmp:
    actual = subprocess.check_output([elf.compile_probe(tmp)], input=''.join(lines),
                                     text=True).splitlines()
assert len(actual) == len(expected)
for i, (a, b) in enumerate(zip(actual, expected)):
    assert a == b, (i, a[:80], b[:80])
print('matches', len(actual)-actual.count('rejected'), 'rejects', actual.count('rejected'),
      'SHA256 newline results', hashlib.sha256('\n'.join(actual).encode()).hexdigest())
