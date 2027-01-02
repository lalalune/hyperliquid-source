"""Static comparison of the sorted duration row iterator."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'duration-collector'))
from compare import lines, decode, validate, show

assert __debug__
addr = 0x3654490
for parent, dest, offset in [(0x387e760, 0x353a200, 0xd5), (0x353a200, addr, 0x194)]:
    ins = decode(parent)
    validate(ins, dest, [offset])
    show([i for i in ins if offset - 25 <= i.address - parent <= offset + 5])
ins = decode(addr)
show(ins)
target = b''.join(i.bytes for i in ins)
src = here.parent / 'duration-btree-collector/map.rs'
for s in [src, here.parent / 'duration-collector/collector.rs']:
    print(s.name, sha256(s.read_bytes()).hexdigest())
cmd = ['rustc', '--edition=2021', '--crate-type=cdylib', '-O', '-Clto=thin',
       '-Ccodegen-units=16', '--emit=obj']
for tool in ['rustc', 'nm', 'objdump']:
    print(lines(tool, '--version')[0])
print(*cmd)


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        subprocess.run([*cmd, '--out-dir', tmp, src], check=True)
        (obj, row), = [(o, l.split()) for o in sorted(Path(tmp).glob('*.o'))
                       for l in lines('nm', '-S', o)
                       if ' T ' in l and 'DedupSortedIter' in l and '4next17' in l]
        sec = '.text.' + row[-1]
        hdr, = [l.split() for l in lines('objdump', '-h', obj) if l.split()[1:2] == [sec]]
        assert int(row[0], 16) == 0 and int(row[1], 16) == int(hdr[2], 16)
        assert not any('R_X86_64_' in l for l in lines('objdump', '-r', '-j', sec, obj))
        pos = int(hdr[5], 16)
        return row, obj.read_bytes()[pos:pos + int(row[1], 16)]


row, raw = build()
assert (row, raw) == build()
print(*row)
print('raw', sha256(raw).hexdigest(), raw.hex())
assert raw == target and len(raw) == 383
for i in range(len(raw)):
    bad = bytearray(raw)
    bad[i] ^= 1
    assert bad != target
assert raw[:-1] != target and raw + b'\0' != target
print('PASS builds=2 raw_equal=383/383 relocations=0 flips=383 length_controls=2')
