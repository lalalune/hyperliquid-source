"""Run from project root after make fde-index. Only the local Rust probe runs."""
from pathlib import Path
from hashlib import sha256
from subprocess import check_output
from array import array
import sys
import tempfile

packet = Path(__file__).resolve().parent
node = 'artifacts/node/115/hl-node'
elf = Path(node).read_bytes()
digest = sha256(elf).hexdigest()
if not (digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
if not (sys.byteorder == 'little' and array('i').itemsize == 4 and __debug__):
    raise AssertionError()
print('RE-012 #3921 Linux x86-64 node #115', digest)
print(sys.version.split()[0], check_output(['rustc', '-V'], text=True).strip())
print(check_output(['objdump', '--version'], text=True).splitlines()[0])
index = Path('work/index/node-115-fde.tsv').read_text().splitlines()
for start, end in [(0x2969e50, 0x296a38d), (0x16290d0, 0x16292fc)]:
    row, = [r for r in index if r.startswith(f'{start:#x}\t{end:#x}\t')]
    print(row)
relocs = check_output(['readelf', '-rW', node], text=True)
if not ('00000000064e0aa0  0000000000000008 R_X86_64_RELATIVE                         16290d0' in relocs):
    raise AssertionError()
for start, end in [(0x296a1a7, 0x296a1d2), (0x16290d0, 0x16292fc)]:
    listing = check_output(["objdump", '-d', '-Mintel', '--start-address='+hex(start),
                        '--stop-address='+hex(end), node], text=True)
    print("\n".join(line.rstrip() for line in listing.splitlines()))
# Ordinal offsets for years 0..400 and flags for 0..399, from the two RIP loads.
offsets = elf[0x46bcaa:0x46be3b]
flags = elf[0x46be3b:0x46bfcb]
if not (offsets[0] == 0 and offsets[-1] == 97):
    raise AssertionError()
if not (all(offsets[i+1]-offsets[i] == int(f < 8) for i, f in enumerate(flags))):
    raise AssertionError()
print('offsets', offsets.hex())
print('flags', flags.hex(), sha256(flags).hexdigest())
inputs, expected = array('i'), array('i')
for year in range(-262143, 262143):
    i = year % 400
    last = 365 + offsets[i+1] - offsets[i]
    packed = (year << 13) | (last << 4) | flags[i]
    rollover = ((year+1) << 13) | 16 | flags[(i+1) % 400]
    inputs.extend([packed-16, packed])
    expected.extend([packed, rollover if year < 262142 else 0])
with tempfile.TemporaryDirectory() as tmp:
    probe = Path(tmp) / 'probe'
    for build in range(2):
        check_output(['rustc', '-O', '--edition=2021', str(packet/'check.rs'), '-o', probe])
        raw = probe.read_bytes()
        if not (raw.count(flags) == 1):
            raise AssertionError()
        offset = raw.index(flags)
        generated = raw[offset:offset+400]
        print('build', build, 'file offset', offset, 'equal bytes 400/400', sha256(generated).hexdigest())
        actual = check_output([probe], input=inputs.tobytes())
        if not (actual == expected.tobytes()):
            raise AssertionError()
        print('date matches', len(expected), sha256(actual).hexdigest())
        if not (bytes([flags[0] ^ 8]) + flags[1:] not in raw):
            raise AssertionError()
        if not (actual[-4:] == bytes(4) and actual[-4:] != rollover.to_bytes(4, 'little', signed=True)):
            raise AssertionError()
        print('wrong year-zero leap bit and unchecked upper rollover rejected')
