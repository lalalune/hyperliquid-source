#!/usr/bin/env python3
"""Model of node #115 routines 0x5d5a200, 0x5d5a270, 0x5d5a2e0
(FDEs 0x5d5a200..0x5d5a265, 0x5d5a270..0x5d5a2d5,
0x5d5a2e0..0x5d5a345).

Chunked array teardown triplet:

1. The holder in rdi points at an inner object: inner = [holder+0x00].
   A null inner returns plainly with nothing freed.
2. Chunk phase: the holder carries chunk-pointer slots. The cursor
   starts at [holder+0x28] and runs while it is below
   [holder+0x48] + 8 (unsigned), stepping 8, so the slot at
   [holder+0x48] itself is included. Per slot, the pointer is freed
   with a sized delete of exactly chunk_size through the _ZdlPvm PLT
   at 0x63f0d80, with no null test on slot pointers.
3. Exit: the routine tail-jumps to the same PLT freeing the inner
   object at ([holder+0x00], [holder+0x08] * 8). The holder itself
   is never freed, and no canary check is performed.

0x5d5a200 and 0x5d5a2e0 use chunk size 0x200; 0x5d5a270 uses 0x1f8.
The shared owners call the three in the fixed order 0x5d5a2e0,
0x5d5a270, 0x5d5a200.

Preconditions (matching the binary's assumptions): the slot range is
well-formed, and chunk pointers point at chunk_size-byte blocks.
"""

ROUTINES = {
    0x5D5A200: 0x200,
    0x5D5A270: 0x1F8,
    0x5D5A2E0: 0x200,
}

OWNER_SEQUENCE = [0x5D5A2E0, 0x5D5A270, 0x5D5A200]
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def visited_slot_count(slot_start_index, slot_bound_index):
    """Slots visited when the cursor runs from slot_start_index while
    below slot_bound_index + 1 (the bound slot itself is included)."""
    for name, value in (("slot_start_index", slot_start_index),
                        ("slot_bound_index", slot_bound_index)):
        if type(value) is not int:
            raise ValueError("%s must be an exact integer" % name)
    return max(0, slot_bound_index - slot_start_index + 1)


def chunked_array_teardown(holder, chunk_size):
    """holder: None (inner null), or {"inner_count": int, "slots": [...]}.
    slots lists the chunk pointers in the order the loop visits them.
    Returns the ordered op list."""
    # Only the three routines exist, with chunk sizes 0x200/0x1f8:
    # any other size (or bool/float/str) is not a modelled routine.
    if type(chunk_size) is not int or chunk_size not in ROUTINES.values():
        raise ValueError("chunk_size must be 0x200 or 0x1f8")
    if holder is None:
        return []
    if not isinstance(holder, dict):
        raise ValueError("holder must be a dict or None")
    try:
        slots = holder["slots"]
    except KeyError:
        raise ValueError("holder missing slots")
    # slots is the visited slot list: a str/dict would iterate
    # characters/keys as phantom chunk frees.
    if isinstance(slots, (str, bytes, dict)):
        raise ValueError("slots must be a list of chunk pointers")
    try:
        slot_iter = iter(slots)
    except TypeError:
        raise ValueError("slots must be iterable")
    ops = []
    for _slot in slot_iter:
        ops.append(("free_chunk", chunk_size))
    # The tail reads +0x08 only after traversing the slot range.
    try:
        inner_count = holder["inner_count"]
    except KeyError:
        raise ValueError("holder missing inner_count")
    count = _qword("inner_count", inner_count)
    ops.append(("free_inner", (count * 8) & MASK64))
    return ops


def owner_sequence_teardown(holders):
    """holders: {routine_address: holder} for the three routines, in
    any order. Returns the ops of the fixed owner sequence
    0x5d5a2e0, 0x5d5a270, 0x5d5a200."""
    if not isinstance(holders, dict) or set(holders) != set(ROUTINES):
        raise ValueError("holders must map exactly the three routines")
    ops = []
    for routine in OWNER_SEQUENCE:
        ops.extend(chunked_array_teardown(holders[routine],
                                           ROUTINES[routine]))
    return ops
