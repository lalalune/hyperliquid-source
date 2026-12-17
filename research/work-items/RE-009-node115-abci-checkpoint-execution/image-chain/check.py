"""Static compact apply evidence. Run from repository root."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from

node = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #115", digest)
fde = 0x13a0a6c
delta, size = unpack_from("<iI", node, fde + 8)
start = fde + 8 + delta
assert (start, start + size) == (0x5a04e40, 0x5a065f8)
body = node[start - 0x1000:start - 0x1000 + size]
assert sha256(body).hexdigest() == "0b02c1aa991621342fe2b8142673bcc4df5b8f4bc7e692779b2802870b114388"
print("FDE", hex(fde), hex(start), hex(start + size), sha256(body).hexdigest())


def check(code):
    def at(va, count):
        return code[va - start:va - start + count]

    assert at(0x5a04ebb, 8) == bytes.fromhex("498b8c2450040000")
    assert at(0x5a04f49, 3) == bytes.fromhex("4939c6")
    assert at(0x5a04f52, 7) == bytes.fromhex("80b99a0b000003")
    for va, opcode, target in [(0x5a04f4c, b"\x0f\x85", 0x5a06290),
                               (0x5a04f59, b"\x0f\x85", 0x5a062b6),
                               (0x5a04fe9, b"\xe8", 0x5483850)]:
        raw = at(va, len(opcode) + 4)
        assert raw.startswith(opcode)
        assert va + len(raw) + unpack_from("<i", raw, len(opcode))[0] == target
    assert node[0x93a641:0x93a641 + 29] == b"assertion failed: features_ok"


check(body)
for va in (0x5a04f54, 0x5a04f58, 0x5a04f5b, 0x5a04fea):
    damaged = bytearray(body)
    damaged[va - start] ^= 1
    try:
        check(damaged)
    except AssertionError:
        print("rejected flipped bit", hex(va))
    else:
        raise ValueError(hex(va))
