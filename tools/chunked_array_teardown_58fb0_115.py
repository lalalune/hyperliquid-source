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

def _pinned(name, expected):
    # CHUNK_SIZE is the exact 0x200 sized-delete
    # length of routine 0x5d58fb0 and MASK64 the
    # holder/inner-count qword width: rebound, each
    # chunk freed at another size, a non-null holder
    # read as the null inner, or the tail size
    # wrapped at another width.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('CHUNK_SIZE', 0x200)
    _pinned('MASK64', (1 << 64) - 1)




def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does.
    An int subclass can override __and__ to invent the sized-delete
    length; a qword field holds an exact integer."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def chunked_array_teardown(holder):
    """holder: None (inner null), or {"inner_count": int, "slots": [...]}.
    slots lists the chunk pointers in the order the loop visits them.
    Returns the ordered op list."""
    _pinned_constants()
    if holder is None or (type(holder) is int
                          and holder & MASK64 == 0):
        return []
    # The holder is the documented plain dict and slots its plain
    # list: a dict subclass spells slots/inner_count through
    # __getitem__ (answering a different count on the tail read),
    # a str/dict/generator slots spells the chunk range by
    # iteration, and a list/string/bool holder or a missing field
    # crashed raw instead of refusing.
    if type(holder) is not dict or not any(
            type(key) is str and key == "slots" for key in holder):
        raise ValueError("holder must be an exact dict with slots")
    slots = holder["slots"]
    if type(slots) is not list:
        raise ValueError("slots must be an exact list")
    ops = []
    for _slot in slots:
        ops.append(("free_chunk", CHUNK_SIZE))
    # The tail reads +0x08 only after traversing the slot range,
    # so its presence is required only here.
    if not any(type(key) is str and key == "inner_count"
               for key in holder):
        raise ValueError("holder is missing inner_count")
    count = _qword("inner_count", holder["inner_count"])
    ops.append(("free_inner", (count * 8) & MASK64))
    return ops
