import sys
from pathlib import Path

with open(sys.argv[1], 'rb') as f:
    def read(va, size):
        f.seek(va - (0x1000 if va >= 0x1000000 else 0))
        return f.read(size)

    def relative(va, width):
        return va + width + int.from_bytes(read(va + width - 4, 4), 'little', signed=True)

    # (load VA, destination offset) in native write order.
    def literal(size, writes, tail=b''):
        out = bytearray(size)
        for va, offset in writes:
            src = relative(va, 7)
            print(hex(va), hex(src), offset)
            out[offset:offset+16] = read(src, 16)
        if tail:
            out[-len(tail):] = tail
        return bytes(out)

    count = literal(27, [(0x447d829, 11), (0x447d834, 0)])
    margin = literal(26, [(0x447d7cd, 10), (0x447d7d8, 0)])
    chars = literal(56, [(0x447d9c3, 32), (0x447d9ce, 16), (0x447d9d9, 0)],
                    read(0x447d9e3 + 2, 8))
    template = read(relative(0x447d941, 7), 48)
    split = 1 + template[0]
    assert template[split] == 0xc0 and split + 3 + template[split+1] == len(template)
    assert template[-1] == 0
    limit = int.from_bytes(read(0x447d914 + 5, 4), 'little')
    assert 0 < limit <= 9
    digit = read(relative(0x1689431, 7) + 2 * limit + 1, 1)
    print(template.hex(), limit, digit.hex())
    length = template[1:split] + digit + template[split+2:-1]

expected = [b'f0 ' + s for s in [count, margin, length, length, chars, chars]] + [b'68 ', b'156 ']
actual = Path(sys.argv[2]).read_bytes().splitlines()
assert expected == actual, (expected, actual)
for i in (0, 1, 2, 4):
    altered = actual.copy()
    altered[i] = altered[i][:-1] + bytes([altered[i][-1] ^ 1])
    assert altered != expected
print('8/8 branches, 4/4 changed final bytes detected')
