#!/usr/bin/env python3
"""Model of node #115 routine 0x5d58fb0 (FDE 0x5d58fb0..0x5d59015).

Chunked array teardown:

1. The holder in rdi points at an inner object: inner = [holder+0x00].
   A null inner returns plainly with nothing freed.
2. Chunk phase: the holder carries chunk-pointer slots. The cursor
   starts at [holder+0x28] and runs while it is below
   [holder+0x48] + 8 (unsigned), stepping 8, so the slot at
   [holder+0x48] itself is included. Per slot, the pointer is freed
   with a sized delete of exactly 0x200 through the _ZdlPvm PLT at
   0x63f0d80, with no null test on slot pointers.
3. Exit: the routine tail-jumps to the same PLT freeing the inner
   object at ([holder+0x00], [holder+0x08] * 8). The holder itself
   is never freed, and no canary check is performed.

Preconditions (matching the binary's assumptions): the slot range is
well-formed, and chunk pointers point at 0x200-byte blocks.
"""

CHUNK_SIZE = 0x200
MASK64 = (1 << 64) - 1


def chunked_array_teardown(holder):
    """holder: None (inner null), or {"inner_count": int, "slots": [...]}.
    slots lists the chunk pointers in the order the loop visits them.
    Returns the ordered op list."""
    if holder is None or (type(holder) is int
                          and holder & MASK64 == 0):
        return []
    if not isinstance(holder, dict):
        raise ValueError("holder must be a map of inner_count and slots")
    try:
        slots = holder["slots"]
    except KeyError:
        raise ValueError("holder is missing slots") from None
    # The slot range is a sequence of chunk pointers: a string,
    # bytes or a map would be walked character/key by character/key
    # and free a chunk per unit, and a non-iterable faults with
    # TypeError instead of refusing.
    if isinstance(slots, (str, bytes, bytearray, dict, set, frozenset)):
        raise ValueError("slots must be a sequence of chunk pointers")
    try:
        iter(slots)
    except TypeError:
        raise ValueError("slots must be a sequence of chunk pointers") from None
    ops = []
    for _slot in slots:
        ops.append(("free_chunk", CHUNK_SIZE))
    # The tail reads +0x08 only after traversing the slot range.
    try:
        count = holder["inner_count"]
    except KeyError:
        raise ValueError("holder is missing inner_count") from None
    if type(count) is not int:
        raise ValueError("inner_count must be a qword integer")
    ops.append(("free_inner", ((count & MASK64) * 8) & MASK64))
    return ops
