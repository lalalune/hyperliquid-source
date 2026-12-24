#!/usr/bin/env python3
"""Model of node #115 routine 0x5d596f0 (FDE 0x5d596f0..0x5d59777).

List teardown followed by a buffer clear:

1. The list head lives at holder+0x10. A null head skips the loop.
   Otherwise the loop walks the chain head to tail: the next
   pointer at node+0x00 is loaded before each free, then the node
   is freed with a sized delete of exactly 0x18 through the
   _ZdlPvm PLT at 0x63f0d80. No per-node payload is disposed.
2. Buffer phase: the count from holder+0x08 and the begin from
   holder+0x00 are loaded, and the buffer is cleared with
   memset(begin, 0, count * 8) through the memset PLT at
   0x63f0a90. The begin and count are reloaded, and the qwords
   at holder+0x10 and holder+0x18 are zeroed.
3. Exit: when the reloaded begin equals holder+0x30 the routine
   returns plainly; otherwise it tail-jumps to the sized-delete
   PLT freeing (begin, count * 8). The begin slot (+0x00) and
   the count slot (+0x08) are not cleared in either path, the
   holder itself is never freed, and no canary check is performed.

Preconditions (matching the binary's assumptions): the list is a
well-formed null-terminated chain, and the count matches the
buffer when the begin is non-inline.
"""

NODE_SIZE = 0x18
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _pinned(name, expected):
    # NODE_SIZE is the 0x18 sized-delete size list_teardown 0x5d596f0
    # frees every chain node with, and MASK64 is the qword width the
    # count, node bound and buffer size wrap at: rebound or deleted,
    # another free size or width passed as the recorded teardown.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('NODE_SIZE', 0x18)
    _pinned('MASK64', 0xffffffffffffffff)

def list_teardown(holder):
    """holder: {"nodes": int (chain length),
    "count": int (buffer element count),
    "buffer_inline": bool (begin == holder+0x30)}.
    Returns the ordered op list."""
    _pinned_constants()
    if type(holder) is not dict or set(holder) != {
            "nodes", "count", "buffer_inline"} or any(
            type(key) is not str for key in holder):
        raise ValueError("holder is not an exact map: %r" % (holder,))
    nodes = holder["nodes"]
    # The chain length is a count of walked nodes: it cannot be negative,
    # fractional or wider than a qword.
    if type(nodes) is not int or not 0 <= nodes <= MASK64:
        raise ValueError("nodes must be an unsigned 64-bit integer")
    buffer_inline = holder["buffer_inline"]
    if type(buffer_inline) is not bool:
        raise ValueError("buffer_inline must be a bool")
    # The buffer count is the qword at holder+0x08, read in the buffer
    # phase at native width; count * 8 wraps mod 2**64. Validate it
    # before materialising the per-node ops: a malformed count with
    # a huge chain length used to hang/OOM building the op list
    # instead of refusing.
    size = (_qword("count", holder["count"]) * 8) & MASK64
    ops = []
    for _ in range(nodes):
        ops.append(("free_node", NODE_SIZE))
    ops.append(("memset_buffer", size))
    ops.append(("clear_list_slots",))
    if not buffer_inline:
        ops.append(("free_buffer", size))
    return ops
