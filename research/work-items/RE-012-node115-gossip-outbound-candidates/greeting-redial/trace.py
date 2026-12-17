"""RE-012 #3927. Follow the normal live connector's retry and state 6."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v

# Inclusive instruction starts in the parent's complete FDE decodes.
spans = [
    (0x5a64f31, 0x5a64f8e), (0x5a64fb6, 0x5a64fb6),
    (0x5a66485, 0x5a66535), (0x5a666d5, 0x5a666d7),
    (0x5a66926, 0x5a66948), (0x5a66980, 0x5a66983),
    (0x5a66b00, 0x5a66b02), (0x5a66b3b, 0x5a66b47),
    (0x5a66bbe, 0x5a66bbe), (0x5a66c2e, 0x5a66c48),
    (0x5a66c76, 0x5a66c83), (0x5a66cc0, 0x5a66cc0),
    (0x5a66cf4, 0x5a66d01), (0x5a66d32, 0x5a66d55),
    (0x5a66d82, 0x5a66d8f), (0x5a66e05, 0x5a66e25),
    (0x5a66fa0, 0x5a66ff7), (0x5a67034, 0x5a67091),
    (0x5a670bc, 0x5a670bc), (0x5a67456, 0x5a6745e),
    (0x5a66ea2, 0x5a66ea4), (0x5a66f78, 0x5a66f9a),
    (0x5a6863a, 0x5a6863a), (0x5a68686, 0x5a68686), (0x5a686d2, 0x5a686d2),
    (0x5a2f55a, 0x5a2f5ac), (0x5a2f5ed, 0x5a2f5ef),
]
v.SPANS.extend(spans)
v.EDGES.update({
    0x5a64fb6: 0x5a66485, 0x5a66488: 0x93c64c, 0x5a664eb: 0x5ab3b90,
    0x5a66535: 0x5a666dc, 0x5a666d7: 0x5a66fbe, 0x5a66926: 0x5ab6ce0,
    0x5a66983: 0x5a66b4c, 0x5a66b02: 0x5a66faa, 0x5a66b3f: 0x5a6694e,
    0x5a66c42: 0x5a67058, 0x5a66c83: 0x5a66d03, 0x5a66cc0: 0x5a66e1b,
    0x5a66d01: 0x5a66c85, 0x5a66d82: 0x5ab5b50, 0x5a66fb1: 0x5a50650,
    0x5a665cb: 0x5a6868b, 0x5a686d2: 0x5a665d1, 0x5a66a12: 0x5a6863f,
    0x5a68686: 0x5a66a18, 0x5a66ea4: 0x5a685f3, 0x5a6863a: 0x5a66eaa,
    0x5a66f89: 0x5a66fa0, 0x5a66f8e: 0x5a66fa0,
    0x5a66fe6: 0x5a2f550, 0x5a66fed: 0x5a67054, 0x5a66ff7: 0x5a67040,
    0x5a6704f: 0x5a66485, 0x5a67056: 0x5a67066, 0x5a67089: 0x64e1358,
    0x5a67091: 0x5a670bc, 0x5a2f561: 0x938f54, 0x5a2f59e: 0x5a2f760,
})
v.SLOTS[0x64e1358] = 0x5ce94c0
v.CHECKS.update({
    0x5a66531: '41833e02', 0x5a66983: '0f84c3010000', 0x5a66c83: '757e',
    0x5a66d49: '4c8d7805', 0x5a66d55: '753a', 0x5a66e0d: '0f85630a0000',
    0x5a66fc8: '498985180c0000', 0x5a66fed: '7565', 0x5a67040: '410fb68d0a0c0000',
    0x5a67048: '418b85040c0000', 0x5a67054: 'b006', 0x5a67066: '4188850e0c0000',
    0x5a67091: '7429', 0x5a67456: 'b034',
})


def inspect(image):
    proof = v.inspect(image)
    raw = bytes.fromhex(proof['instructions']['0x5a66fbe'][0])
    v.require(raw[:2] == b'\x48\xb8' and struct.unpack('<d', raw[2:]) == (2.,), 'seconds')
    rows = []
    for table, index, expected in [(0x93962c, 6, 0x5a66fd7), (0x938f54, 0, 0x5a2f571),
                                   (0x938f54, 3, 0x5a2f597)]:
        offset = image.offset(table + 4 * index)
        entry = image.blob[offset:offset + 4]
        pc = table + struct.unpack('<i', entry)[0]
        v.require(pc == expected and hex(pc) in proof['instructions'], 'resume entry')
        rows.append((hex(table), index, entry.hex(), hex(pc)))
    return proof, rows


image = v.load_image()
proof, rows = inspect(image)
print('RE-012 #3927 #115', proof['target'], 'Capstone', proof['capstone'])
for pc in ('0x5a64aa0', '0x5a2f550'):
    print(pc, proof['fdes'][pc])
print('table/index/bytes/VA', rows, 'sleep seconds 2.0')
print('timer slot 0x64e1358', proof['relative']['0x64e1358'])
print('live outcomes', [row['live'] for row in proof['handshake']['responses']])
for pc, (raw, dis) in proof['instructions'].items():
    if any(lo <= int(pc, 16) <= hi for lo, hi in spans):
        print(pc, raw, dis)

# Mutate only the authenticated in-memory image, bypassing the file hash.
image.blob = bytearray(image.blob)
for pc in (0x5a66d55, 0x5a66fc5, 0x5a67049, 0x5a67055, 0x939644, 0x5a67091):
    offset = image.offset(pc)
    image.blob[offset] ^= 1
    try:
        inspect(image)
    except ValueError as error:
        print('rejected', hex(pc), error)
    else:
        raise AssertionError(hex(pc))
    finally:
        image.blob[offset] ^= 1
