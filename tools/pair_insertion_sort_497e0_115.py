"""Model of node #115 pair insertion sort, 0x5d497e0..0x5d498b5 (RE-001).

The routine sorts a range of 16-byte elements in place (rdi = begin,
rsi = end, exclusive). Each element is a pair of qwords, ordered
ascending by unsigned lexicographic order on (first, second): the
first qwords are compared unsigned, and only when they are equal
are the second qwords compared unsigned.

Pinned algorithm: empty and single-element ranges are no-ops. For
each element from the second to the last, hold the current pair,
scan backward over the already-sorted prefix, shift right each
predecessor strictly greater than the current pair, stop at the
first predecessor less than or equal to it, and store the current
pair in the freed slot. When the current pair is strictly less
than the begin element, the binary's separate block shifts the
whole prefix right and stores it at begin; the observable result
is identical to the backward scan, so the model implements the
scan uniformly. The walk stops at predecessors equal to the
current pair instead of shifting them; because an element carries
no identity beyond its two compared qwords, that has no
observable effect on the output, and no stability claim is made.

A pair is a (first, second) tuple of qwords. Ranges whose length
is not a multiple of 16 elements and inverted ranges are not
characterized: all six call sites pass element-aligned ranges
with begin at most end. Each element is read at native qword
width (the binary compares raw qwords with no check), so bits
above bit 63 never participate; bool/non-integer elements are
still refused.
"""

MASK = (1 << 64) - 1


def insertion_sort(pairs):
    """Return a sorted copy of a list/tuple of (first, second) pairs.

    The input range is not mutated. Each element must be an exact
    2-tuple: unpacking alone would silently accept a bytes/bytearray
    element as its two byte values, a dict as its two keys, or a
    list, none of which is the documented pair shape.
    """
    # Identity, not membership: tuple membership compares with
    # ==, so a metaclass __eq__ answering True passed a foreign
    # iterable as the pair range the routine sorts.
    if type(pairs) is not list and type(pairs) is not tuple:
        raise ValueError("pairs must be an exact list or tuple")
    if pairs:
        # MASK is the native qword width: a rebound or deleted
        # module constant is not that width -- MASK=0 collapsed
        # every pair to (0, 0), a narrow mask truncated the
        # compared qwords, and a deleted constant crashed raw.
        # Checked only for a non-empty range, the arm that
        # reads it; an empty range stays a no-op.
        if type(globals().get("MASK")) is not int or \
                globals().get("MASK") != (1 << 64) - 1:
            raise ValueError("pair mask constant is not the qword mask")
    out = []
    for pair in pairs:
        if type(pair) is not tuple or len(pair) != 2:
            raise ValueError("element must be an exact (first, second) tuple")
        first, second = pair
        if type(first) is not int or type(second) is not int:
            raise ValueError("qword out of range")
        out.append((first & MASK, second & MASK))
    for i in range(1, len(out)):
        cur = out[i]
        j = i - 1
        while j >= 0 and out[j] > cur:
            out[j + 1] = out[j]
            j -= 1
        out[j + 1] = cur
    return out
