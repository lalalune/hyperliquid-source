#!/usr/bin/env python3
"""Model of node #115 routine 0x5d58ed0 (FDE 0x5d58ed0..0x5d58f02).

Buffer-inner teardown:

1. The holder in rdi points at an inner object: inner = [holder+0x00].
   A null inner returns plainly with nothing freed.
2. Buffer phase: buffer = [inner+0x00]. A null buffer skips the buffer
   free. Otherwise the buffer is freed with a sized delete of
   ([inner+0x10] - buffer) bytes through the _ZdlPvm PLT at
   0x63f0d80. The qword at inner+0x08 is never read.
3. Exit: the routine tail-jumps to the same PLT freeing the inner
   object itself at a fixed size of 0x18 bytes. The holder itself
   is never freed, and no canary check is performed.

Preconditions (matching the binary's assumptions): the buffer range
is well-formed, with the capacity end at or above the buffer begin.
"""

INNER_SIZE = 0x18
MASK64 = (1 << 64) - 1


def buffer_inner_teardown(holder):
    """holder: None (inner null), or {"buffer_begin": int|None,
    "buffer_cap_end": int}. None or integer zero means a null buffer
    pointer (buffer free skipped, inner free still runs).
    Returns the ordered op list."""
    if holder is None or (type(holder) is int
                          and holder & MASK64 == 0):
        return []
    if isinstance(holder, int):
        # An int subclass spells the inner pointer through its own
        # __and__: it fell through the exact-int null check above
        # and crashed on the dict subscript instead of being
        # refused as a pointer spelling.
        raise ValueError("holder must be None, a dict, or a qword")
    ops = []
    begin = holder["buffer_begin"]
    if begin is not None:
        if type(begin) is not int:
            # Exact int only: an int subclass spells the pointer
            # through its own __and__, so a non-null begin could
            # mask to null (free skipped) or a null begin mask to
            # non-null (a buffer the binary never frees).
            raise ValueError("buffer_begin must be a qword pointer")
        begin &= MASK64
    if begin:
        cap_end = holder["buffer_cap_end"]
        if type(cap_end) is not int:
            # Exact int only: the sized-delete size is computed
            # with cap_end's own __sub__ for a subclass, so the
            # freed size was whatever the subclass returned.
            raise ValueError("buffer_cap_end must be a qword pointer")
        # The sized delete size is the unchecked qword subtraction.
        ops.append(("free_buffer", (cap_end - begin) & MASK64))
    ops.append(("free_inner", INNER_SIZE))
    return ops
