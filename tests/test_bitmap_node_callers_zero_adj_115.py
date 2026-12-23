"""Adjusted size 0 wraps at 64 bits in the bitmap word count.

The ctor (0x60f4a00) zero-extends the u32 at node+0x30 into r13
(0x60f4b12) and computes lea -1(%r13),%rax; shr %cl,%rax; div %rcx
(0x60f4b73..0x60f4b7f). Adjusted size 0 is reachable on the kind-0
path when size == 4*mag + 4 (e.g. size 8, mag 1: the size-4 >= adj
check at 0x60f4c49 passes), so the count is the huge unsigned
result, not an empty bitmap.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from bitmap_node_callers_115 import bitmap_words, ctor

MASK64 = (1 << 64) - 1


def native_words(adj, shift):
    return (((adj - 1) & MASK64) >> shift) // 32 + 1


def test_zero_adjusted_size_wraps():
    for shift in (0, 1, 2, 7):
        assert bitmap_words(0, shift) == native_words(0, shift)
    assert bitmap_words(0, 1) == 288230376151711744


def test_nonzero_adjusted_size_unchanged():
    for adj, shift in ((1, 0), (32, 0), (33, 0), (64, 1), (65, 1),
                       (76, 2), (0xFFFFFFFF, 0)):
        assert bitmap_words(adj, shift) == native_words(adj, shift)


def test_ctor_reaches_zero_adjusted_size():
    # Kind 0, size 8, trailing u32 1 -> mag 1, adj = 8 - (4 + 4) = 0,
    # and node.size stays 8, so the bitmap tail runs with adj 0.
    # count 0 keeps this test off the allocation itself.
    node, _seed, _moved = ctor(
        {0x00: 0x1000, 0x08: 8, 0x10: 0, 0x18: 0},
        0, 0x2000, 12345, 1)
    assert node.adj == 0 and node.size == 8 and node.mag == 1


if __name__ == "__main__":
    test_zero_adjusted_size_wraps()
    test_nonzero_adjusted_size_unchanged()
    test_ctor_reaches_zero_adjusted_size()
    print("bitmap zero-adj tests OK")
