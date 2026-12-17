"""RE-012 #3927. Extend the parent static inspection for the live timeout."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v

# Inclusive instruction starts. Reuse the parent's FDE decoding and flag trace.
spans = [
    (0x5a64b25, 0x5a64b35), (0x5a64cd8, 0x5a64cde),
    (0x5a64d14, 0x5a64d26), (0x5a64d4c, 0x5a64d59),
    (0x5a64ddc, 0x5a64de4), (0x5a64e89, 0x5a64ed7),
    (0x5a664eb, 0x5a664f8), (0x5a66926, 0x5a66948),
    (0x5a66b45, 0x5a66b47), (0x5a66c2e, 0x5a66c42),
    (0x5a67058, 0x5a670bc), (0x5a670f7, 0x5a67108),
    (0x5a672a5, 0x5a672a9), (0x5a67456, 0x5a6745e),
    (0x5a68556, 0x5a68561),
]
v.SPANS.extend(spans)
v.EDGES.update({
    0x5a64b2d: 0x4593d0, 0x5a64d1d: 0x64e0f70, 0x5a664eb: 0x5ab3b90,
    0x5a664f8: 0x5a67064, 0x5a66926: 0x5ab6ce0, 0x5a66948: 0x5a66b45,
    0x5a66b47: 0x5a67066, 0x5a66c42: 0x5a67058, 0x5a67089: 0x64e1358,
    0x5a67091: 0x5a670bc, 0x5a6745e: 0x5a68556,
})
v.SLOTS.update({0x64e0f70: 0x15ed960, 0x64e1358: 0x5ce94c0})
v.CHECKS.update({0x5a64b27: '0f85a9000000', 0x5a67091: '7429', 0x5a67456: 'b034'})
image = v.load_image()
proof = v.inspect(image)
print(proof['target'], 'Capstone', proof['capstone'], proof['fdes']['0x5a64aa0'])
print('seconds', proof['seconds'], 'relative slots', proof['relative'])
for pc, (raw, dis) in proof['instructions'].items():
    if any(start <= int(pc, 16) <= end for start, end in spans):
        print(pc, raw, dis)

# Bypass the file digest for local controls on a private in-memory copy.
image.blob = bytearray(image.blob)
for pc in (0x4593d6, 0x5a66c44, 0x5a67091, 0x5a67457):
    offset = image.offset(pc)
    image.blob[offset] ^= 1
    try:
        v.inspect(image)
    except ValueError as error:
        print('rejected', hex(pc), error)
    else:
        raise AssertionError(hex(pc))
    finally:
        image.blob[offset] ^= 1
