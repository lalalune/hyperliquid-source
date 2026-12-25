"""Regression: 9..16-byte arm of the 0x61c38a0 hash (node #115).

research/work-items/RE-001-hashlinklist-insert-115/
wyhash-61c38a0.objdump.txt, first lane in rcx, second in rdi:

    61c38d0: mov %rax,%rdi
    61c38d3: mov %rcx,%rax     <- multiplicand copied here
    61c38d6: add %rsi,%rcx     <- length joins the sum afterwards
    61c38d9: mul %rdi          <- rax (no length) * rdi
    61c38dc: add %rdi,%rcx
    61c38df: xor %rax,%rdx
    61c38e2: add %rdx,%rcx

The model multiplied (lane + length) by the second lane, so every
9..16-byte transformed key hashed, and could bucket, wrongly.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import hash64_61c38a0_115 as sibling
import hashlinklist_insert_115 as packet

MASK = (1 << 64) - 1


def native_9_to_16(data):
    """The arm at 0x61c38b4..0x61c3907, one register step per line."""
    rsi = len(data)
    rcx = 0xBE4BA423396CFEB8 ^ int.from_bytes(data[:8], "little")
    rax = 0x1CAD21F72C81017C ^ int.from_bytes(data[rsi - 8:], "little")
    rdi = rax                                   # 61c38d0
    rax = rcx                                   # 61c38d3
    rcx = (rcx + rsi) & MASK                    # 61c38d6
    product = rax * rdi                         # 61c38d9
    rax, rdx = product & MASK, product >> 64
    rcx = (rcx + rdi) & MASK                    # 61c38dc
    rdx ^= rax                                  # 61c38df
    rcx = (rcx + rdx) & MASK                    # 61c38e2
    rax = (rcx >> 0x25) ^ rcx                   # 61c38e5..61c38ec
    rax = (rax * 0x165667B19E3779F9) & MASK     # 61c38ef..61c38f9
    return rax ^ (rax >> 0x20)                  # 61c38fd..61c3904


def samples(length):
    yield bytes(length)
    yield b"\xff" * length
    for step in (1, 37, 101):
        yield bytes((i * step + 11) & 0xFF for i in range(length))


def test_arm_follows_the_register_order():
    for length in range(9, 17):
        for data in samples(length):
            assert packet.hash64(data) == native_9_to_16(data)


def test_pinned_vectors():
    # Literals, so a shared mistake in the helpers cannot hide.
    assert packet.hash64(bytes(range(9))) == 0x93557756B5DAE4DD
    assert packet.hash64(bytes(range(16))) == 0x4BFE2FF1655E8360


def test_every_length_agrees_with_the_sibling_model():
    # hash64_61c38a0_115 models the same body independently.
    for length in range(129):
        for data in samples(length):
            assert packet.hash64(data) == sibling.hash64(data), length


def test_insert_uses_the_native_bucket():
    # A 24-byte key reaches the hash as 16 bytes after the first
    # transform pair (0x605f79a: lea -0x8(%rax),%rcx).
    key = bytes(range(24))
    rep = packet.HashLinkListRep(1 << 16, terminal=packet.identity_transform)
    bucket = ((1 << 16) * native_9_to_16(key[:16])) >> 64
    assert rep.insert(packet.Record(key)) == ("empty-bucket", bucket)
    assert rep.buckets[bucket].key == key


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    for name, fn in tests:
        fn()
        print("PASS", name)
    print("%d tests passed" % len(tests))
