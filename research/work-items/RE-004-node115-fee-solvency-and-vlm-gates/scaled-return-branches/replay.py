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


window(0xd7b4d0, 0x2a8ae60, 0x2a8b095)
window(0xd85c78, 0x2c2cb40, 0x2c2cf4a, 0x2c2cb79, 0x2c2cba5)
window(0x118d13c, 0x2c59480, 0x2c5995b, 0x2c595cb, 0x2c59697)
pin(0x2a8afe1, '4c8b7140 488b5948 4c89f0 4801e8 7257 4889da 4c01e2 7274')
pin(0x2c2cb79, 'e8e2e2e5ff 483d00e1f505 731f')
pin(0x2c595cb, 'e89018e3ff 4989c4')
pin(0x2c5961a, 'e84118e3ff 4889c5 4c01e0 7211')
pin(0x2c5965d, '483d00943577')
pin(0x2c59672, '760c 6641c745001901')

# Decode both unsigned comparisons and the error payload from the ELF.
def read(fmt, va):
    return struct.unpack_from('<'+fmt, b, va-0x1000)[0]


def continues(cmp_va, branch, value):
    bound = read('I', cmp_va+2)
    return {0x73: value >= bound, 0x76: value <= bound}[read('B', branch)]


divisor_va = 0x2c2cb96 + read('i', 0x2c2cb92)
divisor = struct.unpack_from('<d', b, divisor_va)[0]
assert (divisor_va, divisor) == (0x459498, 100.0)
print('divisor', hex(divisor_va), divisor, 'error words', hex(read('H', 0x2c2cb99)), hex(read('H', 0x2c59679)))
max64 = 2**64-1
for scaled, raw, sub in [
    (2000000000, 2000000000, 0), (2000000001, 2000000001, 0),
    (0, max64, 0), (1, 0, 0), (99999999, 100000000, 0), (100000000, 0, 0),
    (100000001, 1, 0), (1999999999, 0, 0), (2000000000, 0, 0),
    (2000000001, 1, 0), (1500000000, 1, 500000000), (1500000000, 1, 500000001),
    (max64, 1, 1), (max64-1, 1, 1)
]:
    cancel = 'ok' if continues(0x2c2cb7e, 0x2c2cb84, scaled) else struct.pack('>d', scaled/divisor).hex()
    combined = 'ok' if continues(0x2c5965d, 0x2c59672, min(max64, scaled+sub)) else hex(read('H', 0x2c59679))
    print('case', scaled, raw, sub, cancel, combined, int(scaled+sub > max64))
