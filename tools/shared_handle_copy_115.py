"""Model of node #115 routine 0x5d50400: copy the active
reference-counted handle out of a two-slot holder.

Holder layout (byte offsets, from the routine itself):

* slot A at +0x00: a 16-byte (pointer, control) pair.
* selector pointer at +0x10: null, or pointing at an object whose
  byte at +0x68 selects the slot.
* slot B at +0x20: a 16-byte (pointer, control) pair, same shape.

Selection: selector null -> slot A; selector flag byte 0 -> slot A;
selector flag byte non-zero -> slot B. The copy is a verbatim
16-byte copy; the routine returns the destination pair and does NOT
release the destination's previous pair (callers pass fresh
temporaries). If the copied control block is non-null, its 32-bit
count at control +0x08 increases by exactly 1 modulo 2**32: the
binary's dword add wraps at the top of the range, so a count of
0xFFFFFFFF becomes 0. The binary uses a lock-prefixed add when the
global byte at 0x64ed290 is 0 and a plain add otherwise. The model
records which form applies but both forms have the same observable
effect on the count, so the count update is identical either way.

The model is deliberately data-only: pointers are opaque tokens and
control blocks are objects carrying a count. It never dereferences
a dangling pointer, and it raises on malformed model inputs
(non-integer flag/count/global byte) as a model safety property, not a
binary claim. The selector flag and global byte are single bytes and the
count is a dword, so integer inputs are read at that native width.
"""

MASK32 = (1 << 32) - 1


class ControlBlock:
    """A control block carrying the count at control +0x08."""

    def __init__(self, count=0):
        if not isinstance(count, int) or isinstance(count, bool):
            raise TypeError("count must be an integer dword")
        # Count at control +0x08 is a dword: read at native width.
        self.count = count & MASK32


class Selector:
    """The selector object: only its byte at +0x68 is read."""

    def __init__(self, flag):
        if not isinstance(flag, int) or isinstance(flag, bool):
            raise TypeError("flag must be an integer byte")
        # Selector byte at +0x68: only the low byte participates.
        self.flag = flag & 0xFF


class Holder:
    """Two handle slots plus an optional selector.

    A handle is a (pointer, control) pair; pointer is an opaque
    token, control is a ControlBlock or None.
    """

    def __init__(self, slot_a, selector, slot_b):
        self.slot_a = slot_a
        self.selector = selector
        self.slot_b = slot_b


def copy_active_handle(holder, global_byte=0):
    """Copy the active handle, following routine 0x5d50400.

    Returns (pointer, control, add_form) where add_form is "lock"
    when the global byte is 0, "plain" when it is non-zero, and
    None when no count was incremented (copied control is None).
    The caller's destination pair is replaced by the returned pair;
    the old destination pair is not released.
    """
    if not isinstance(global_byte, int) or isinstance(global_byte, bool):
        raise TypeError("global_byte must be an integer byte")
    # Global byte at 0x64ed290: only the low byte participates.
    global_byte &= 0xFF
    if holder.selector is None or holder.selector.flag == 0:
        pointer, control = holder.slot_a
    else:
        pointer, control = holder.slot_b
    if control is None:
        return pointer, control, None
    control.count = (control.count + 1) & MASK32
    return pointer, control, ("lock" if global_byte == 0 else "plain")
