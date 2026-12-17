"""Reader state after returning from either chain decoder."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"json-quoted-value"))
from replay import body, position, table

vectors = bytearray()
count = 0
for va, base in [(0x2674e40, 0x5f2984), (0x467f590, 0x7d3fb0)]:
    outer = body(va)
    i = {a-va: op for a, op in outer.items()}
    assert i[0xa1].operands[1].imm == ord("{")
    assert i[0xaa].disp == i[0x187].disp == 72
    assert i[0xae].operands[0].imm == va+0xc7
    assert i[0x18d].operands[0].imm == va+0x1a1
    assert i[0xb0].disp == i[0xbe].disp == i[0x18f].disp == i[0x19e].disp == 73
    assert i[0xb6].operands[0].imm == va+0x272
    assert i[0xbc].mnemonic == "dec" and i[0xbe].mnemonic == "mov"
    assert i[0xc1].operands[0].imm == va+0x24e
    assert i[0x256].operands[0].imm == va+0x5f
    limit = i[0x24e].operands[1].imm
    assert i[0xd0].disp == 40 and i[0x19c].mnemonic == "inc"
    assert table(base, outer)[4] == va+0x181
    # Cursor and diagnostic contracts from json-unit-object and json-payload-type.
    for token, end, status in [
        (b'{"Local":null}!', 14, 50), (b'{"Bad":null}', 6, 0),
        (b'{"Local":true}', 13, 100), (b'{"Local":null,', 13, 10),
        (b'{"Local":nul', 12, 5), (b'"Local"!', 7, 50), (b'"x"', 3, 0)
    ]:
        for depth in range(257):
            for prefix, ws in [(b'', b''), (b'x\n', b' \r\n\t')]:
                data = prefix+ws+token
                start = len(prefix+ws)
                cursor, after, code = start+end, depth, status
                line, col = position(data[:cursor]) if status != 50 else (0, 0)
                if token.startswith(b'{') and depth != 256:
                    if depth == 0:
                        cursor, code, line, col = len(prefix), 255, 0, 0
                    else:
                        after -= 1
                        if after:
                            after += 1
                        else:
                            cursor, code = start, limit
                            line, col = position(data[:cursor+1])
                vectors.extend(struct.pack('<8H', len(data), len(prefix), depth,
                                           cursor, after, code, line, col)+data)
                count += 1
probe = ['work/chain-depth']
subprocess.run(probe, input=vectors, check=True)
print('matched', count, hashlib.sha256(vectors).hexdigest())
for index in range(6, 16, 2):
    bad = vectors.copy()
    bad[index] ^= 1
    r = subprocess.run(probe, input=bad, capture_output=True)
    assert r.returncode and b'assertion' in r.stderr
    print('rejected', index)
