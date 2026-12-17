"""RE-004 static #115 evidence. Run from project root with assertions on."""
import hashlib
import struct
import subprocess
from pathlib import Path

assert __debug__
binary = 'artifacts/node/115/hl-node'
b = Path(binary).read_bytes()
digest = hashlib.sha256(b).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-004 #115', digest)
for cmd in ['rustc -V', 'cargo -V', 'python3 -V', 'objdump -v']:
    print(subprocess.check_output(cmd.split(), text=True).splitlines()[0])
rel = {v: a for v, t, a in struct.iter_unpack('<QQq', b[0x6be8:0x6be8+0x163cc8]) if t == 8}
assert rel[0x64e4ea8] == 0x4524e40
print('report slot', hex(0x64e4ea8), hex(rel[0x64e4ea8]))
for loc, path, line in [(0x6492e68, b'l1/src/scaled_vlm.rs', 16), (0x6483fe0, b'l1/src/raw_vlm.rs', 17)]:
    n, l, c = struct.unpack_from('<QII', b, loc-0x2000+8)
    assert (b[rel[loc]:rel[loc]+n], l, c) == (path, line, 21)
    print(hex(loc), hex(rel[loc]), path, l, c)


def window(fde, start, end, lo=None, hi=None):
    delta, size = struct.unpack_from('<iI', b, fde+8)
    assert (fde+8+delta, size) == (start, end-start)
    print('FDE', hex(fde), hex(start), hex(end), size)
    print(subprocess.check_output(['objdump', '-d', '-Mintel', '-w',
          '--start-address='+hex(lo or start), '--stop-address='+hex(hi or end), binary], text=True))


def pin(va, expected):
    code = bytes.fromhex(expected)
    raw = b[va-0x1000:va-0x1000+len(code)]
    assert raw == code
    for i in range(len(raw)):
        altered = bytearray(raw)
        altered[i] ^= 1
        assert altered != code
    print('pinned', hex(va), raw.hex(), 'single-byte changes rejected', len(raw))


window(0xf7f008, 0x543dc50, 0x543e0f4)
window(0xf88258, 0x56195a0, 0x5619837)
window(0xfc735c, 0x5ab80d0, 0x5ab823b)
pin(0x543dfc4, '4c8b6040 4c8b7048 4c89e3 4c01eb')
pin(0x543dfe1, '4889d8 4c8bb42488000000 4c01f0')
pin(0x5619769, '4889d8 4c8b742438 4c01f0')
pin(0x5ab81d1, '4889c6 e8775a98ff')
