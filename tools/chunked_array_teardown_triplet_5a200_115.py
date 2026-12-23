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

def _pinned(name, expected):
    # ROUTINES maps each routine to its sized-delete
    # chunk size (0x200/0x1f8/0x200), OWNER_SEQUENCE
    # is the fixed owner call order 0x5d5a2e0,
    # 0x5d5a270, 0x5d5a200 and MASK64 the holder/
    # inner-count qword width: rebound or mutated
    # in place, chunks freed at another size, the
    # owners ran in another order, or a non-null
    # holder read as the null inner.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('ROUTINES', {0x5D5A200: 0x200, 0x5D5A270: 0x1F8, 0x5D5A2E0: 0x200})
    _pinned('OWNER_SEQUENCE', [0x5D5A2E0, 0x5D5A270, 0x5D5A200])
    _pinned('MASK64', (1 << 64) - 1)




def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def visited_slot_count(slot_start_index, slot_bound_index):
    """Slots visited when the cursor runs from slot_start_index while
    below slot_bound_index + 1 (the bound slot itself is included)."""
    # Slot indices are native offsets: bool/float spellings must
    # not alias an index (True/True read as one visited slot,
    # 0.5/2.5 as three).
    if type(slot_start_index) is not int or \
            type(slot_bound_index) is not int:
        raise ValueError("slot indices must be exact integers")
    return max(0, slot_bound_index - slot_start_index + 1)


def chunked_array_teardown(holder, chunk_size):
    """holder: None (inner null), or {"inner_count": int, "slots": [...]}.
    slots lists the chunk pointers in the order the loop visits them.
    Returns the ordered op list."""
    # The inner pointer at [holder+0x00] is a qword: a plain 0
    # (or 2**64 wrapping to it) is the same null inner that
    # returns plainly, not only None -- as the 0x5d58fb0 sibling
    # model already reads it.
    _pinned_constants()
    if holder is None or (type(holder) is int
                          and holder & MASK64 == 0):
        return []
    if not isinstance(holder, dict):
        raise ValueError("holder must be a dict or the null inner")
    # The sized-delete size is a size_t qword: refuse bool/str
    # spellings and read wide values at native width, before any
    # chunk is freed.
    chunk_size = _qword("chunk_size", chunk_size)
    # A missing field crashed raw with KeyError instead of
    # refusing, as the 0x5d58fb0 sibling already refuses it.
    # inner_count stays unread until the tail, below.
    try:
        slots = holder["slots"]
    except KeyError:
        raise ValueError("holder is missing slots")
    # ``slots`` lists chunk pointers in visit order. A dict would
    # free once per key, bytes/str once per byte/character, and a
    # set in arbitrary order -- none is the ordered slot range.
    # (A generator stays allowed: the range is walked once.)
    if isinstance(slots, (dict, bytes, bytearray, memoryview,
                          str, set, frozenset)):
        raise ValueError("slots must be the ordered slot range")
    if isinstance(slots, (list, tuple)) \
            and type(slots) not in (list, tuple):
        # A list/tuple subclass spells the slot range through
        # __iter__, freeing chunks the range never held (or
        # skipping ones it did); a plain generator stays allowed,
        # as the range is walked once.
        raise ValueError("slots must be the ordered slot range")
    # A non-iterable slots crashed raw with TypeError; the
    # ordered range (list or the pinned generator) is walked once.
    try:
        slot_iter = iter(slots)
    except TypeError:
        raise ValueError("slots must be the ordered slot range")
    ops = []
    for _slot in slot_iter:
        ops.append(("free_chunk", chunk_size))
    # The tail reads +0x08 only after traversing the slot range.
    try:
        inner_count = holder["inner_count"]
    except KeyError:
        raise ValueError("holder is missing inner_count")
    count = _qword("inner_count", inner_count)
    ops.append(("free_inner", (count * 8) & MASK64))
    return ops


def owner_sequence_teardown(holders):
    """holders: {routine_address: holder} for the three routines, in
    any order. Returns the ops of the fixed owner sequence
    0x5d5a2e0, 0x5d5a270, 0x5d5a200."""
    # The holders map is the documented plain dict keyed by exact
    # routine address: a dict subclass spells a holder for every
    # routine through __getitem__, and a float key hash-equals an
    # address without being it.
    _pinned_constants()
    if type(holders) is not dict or any(
            type(key) is not int for key in holders):
        raise ValueError(
            "holders must be an exact dict keyed by routine address")
    ops = []
    for routine in OWNER_SEQUENCE:
        # A missing routine (or a non-mapping holders) crashed
        # raw with KeyError/TypeError/IndexError instead of refusing.
        try:
            holder = holders[routine]
        except (KeyError, TypeError, IndexError):
            raise ValueError(
                "holders is missing routine %#x" % routine)
        ops.extend(chunked_array_teardown(holder,
                                           ROUTINES[routine]))
    return ops
