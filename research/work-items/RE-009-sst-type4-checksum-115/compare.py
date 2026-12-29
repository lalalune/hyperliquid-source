"""Offline before/after replay. From the repository root, run on stdin."""
import csv
import hashlib

from tools import checksum115 as m

print('checker', hashlib.sha256(m.Path(m.__file__).read_bytes()).hexdigest())
data = m.TARGET.read_bytes()
m.authenticate(data)
print('target', hashlib.sha256(data).hexdigest())
packet = m.PACKET.parent / 'RE-009-sst-block-trailer-115'
sections = m.unique_sections(data)


def read(va, n):
    off = m.file_offset(sections, va, n)
    return data[off:off + n]


for row in csv.DictReader((packet / 'native.tsv').read_text(encoding="utf-8").splitlines(), delimiter='\t'):
    a, b = int(row['start'], 16), int(row['end'], 16)
    assert hashlib.sha256(read(a, b - a)).hexdigest() == row['sha256']
    print('matched range', hex(a), hex(b))
lines = (packet / 'instructions.txt').read_text(encoding="utf-8").splitlines()
for line in lines:
    va, raw, insn = line.split('\t')
    expected = bytes.fromhex(raw)
    assert read(int(va[:-1], 16), len(expected)) == expected
print('matched SST instruction windows', len(lines))
table = read(0x97ec80, 192)
body = read(0x61db6e0, 0x61db85a - 0x61db6e0)
assert all(table[i:i + 8] in body for i in range(0, 128, 8))
print('matched 16 immediate qwords to first 128 bytes at 0x97ec80')
for line in (packet / 'expected.txt').read_text(encoding="utf-8").splitlines():
    fields = dict(field.split('=') for field in line.split())
    if fields['type'] != '4':
        continue
    block = bytes.fromhex(fields['bytes'])
    want = int.from_bytes(block[-4:], 'little')
    print('type=4 payload=' + fields['length'], 'stored=0x%08x' % want)
    try:
        got = m.compute_checksum(4, block[:-4])
    except ValueError as err:
        print(type(err).__name__, str(err))
    else:
        assert got == want
        print('computed=0x%08x' % got)
