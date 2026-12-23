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

def _pinned(name, expected):
    # INNER_SIZE is the fixed 0x18-byte inner object
    # and MASK64 the qword width of the buffer
    # pointers: rebound, the inner freed at another
    # size, or a live buffer pointer masked to null
    # so its sized delete was skipped.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)



def buffer_inner_teardown(holder):
    """holder: None (inner null), or {"buffer_begin": int|None,
    "buffer_cap_end": int}. None or integer zero means a null buffer
    pointer (buffer free skipped, inner free still runs).
    Returns the ordered op list."""
    _pinned('INNER_SIZE', 0x18)
    _pinned('MASK64', (1 << 64) - 1)
    if holder is None or (type(holder) is int
                          and holder & MASK64 == 0):
        return []
    # The holder is the documented plain dict: a dict subclass
    # spells buffer_begin/buffer_cap_end through __getitem__, a
    # list/string/bool crashes raw on the field read, and a
    # missing field crashed with KeyError instead of refusing.
    if type(holder) is not dict or not any(
            type(key) is str and key == "buffer_begin" for key in holder):
        raise ValueError("holder must be an exact dict with buffer_begin")
    ops = []
    begin = holder["buffer_begin"]
    if begin is not None:
        # Exact int only: an int subclass can override __and__ to
        # mask a live buffer pointer to null (skipping its free) or
        # __sub__ to invent the sized-delete length; a qword pointer
        # field holds an exact integer.
        if type(begin) is not int:
            raise ValueError("buffer_begin must be a qword pointer")
        begin &= MASK64
    if begin:
        # buffer_cap_end is loaded only on this arm (a null begin
        # skips it), so its presence is required only here.
        if not any(type(key) is str and key == "buffer_cap_end"
                   for key in holder):
            raise ValueError("holder is missing buffer_cap_end")
        cap_end = holder["buffer_cap_end"]
        if type(cap_end) is not int:
            raise ValueError("buffer_cap_end must be a qword pointer")
        # The sized delete size is the unchecked qword subtraction.
        ops.append(("free_buffer", ((cap_end & MASK64) - begin) & MASK64))
    ops.append(("free_inner", INNER_SIZE))
    return ops
