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
byte reached through the __libc_single_threaded GOT slot at 0x64ed290
is 0 and a plain add otherwise. Its runtime value is an input. The model
records which form applies but both forms have the same observable
effect on the count, so the count update is identical either way.

The model is deliberately data-only: pointers are opaque tokens and
control blocks are objects carrying a count. It never dereferences
a dangling pointer, and it raises on malformed model inputs
(non-integer flag/count/global byte) as a model safety property, not a
binary claim. The selector flag and global byte are single bytes and the
count is a dword, so integer inputs are read at that native width.
"""

from decimal import Decimal
from fractions import Fraction

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque pointer token: False, 0.0 and
    # Decimal(0) hash/compare as the null qword yet read as a
    # live pointer (cf. sibling_driver_115._is_null_qword and
    # two_flag_lazy_init_115._is_null_ptr). Refuse them.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("pointer qword is not an exact integer: %r"
                         % (value,))
    # Pointer qwords (the selector at holder +0x10 and the copied
    # pair's control pointer) read an exact-int spelling wrapping
    # to 0 as the same null as None; opaque tokens stay live.
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _word(value, mask, name):
    # Flag/global byte are single bytes and the count a dword:
    # read each exactly, so an int subclass (like bool) cannot
    # alias a native-width value.
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    return value & mask


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    # Only an exact str key in the instance dict is the stored
    # field: subscript also found a str-subclass key
    # hash-equal to selector/flag/slot_a/slot_b/count, so the
    # slot selection, the copied pair, and the count increment
    # were read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise TypeError("%s is missing field %r" % (label, name))


class ControlBlock:
    """A control block carrying the count at control +0x08."""

    def __init__(self, count=0):
        self.count = _word(count, MASK32, "count")


class Selector:
    """The selector object: only its byte at +0x68 is read."""

    def __init__(self, flag):
        self.flag = _word(flag, 0xFF, "flag")


class Holder:
    """Two handle slots plus an optional selector.

    A handle is a (pointer, control) pair; pointer is an opaque
    token, control is a ControlBlock or a null qword (None, or an
    exact int wrapping to 0). The selector is a Selector or the
    same null qword.
    """

    def __init__(self, slot_a, selector, slot_b):
        self.slot_a = slot_a
        self.selector = selector
        self.slot_b = slot_b


def copy_active_handle(holder, global_byte=0):
    """Copy the active handle, following routine 0x5d50400.

    Returns (pointer, control, add_form) where add_form is "lock"
    when the global byte is 0, "plain" when it is non-zero, and
    None when no count was incremented (copied control is a null
    qword, returned as None). The caller's destination pair is
    replaced by the returned pair; the old destination pair is
    not released.
    """
    # Exact holder/selector/slot/control shapes: a Holder
    # subclass spells the slots it yields, a non-null selector
    # that is not a Selector crashes raw on the flag read (a
    # Selector subclass spells the flag), a list/string slot
    # unpacks into a pair it is not, and a string/nonzero-int
    # control crashed raw on the count read. Only the selected
    # slot is read, so the other slot stays unchecked.
    if type(holder) is not Holder:
        raise TypeError("holder must be an exact Holder")
    selector = _field(holder, "selector", "holder")
    if not _is_null_qword(selector) and type(selector) is not Selector:
        raise TypeError("selector must be an exact Selector")
    if _is_null_qword(selector) \
            or _word(_field(selector, "flag", "selector"),
                     0xFF, "flag") == 0:
        slot = _field(holder, "slot_a", "holder")
    else:
        slot = _field(holder, "slot_b", "holder")
    if type(slot) is not tuple or len(slot) != 2:
        raise TypeError("handle slot must be an exact pair")
    pointer, control = slot
    # The copied pointer is the pair's first qword: a bool,
    # float/complex or int/str-subclass spelling compares
    # equal to a pointer value it is not (True == 1,
    # 1.0 == 1), so the returned pair would carry a pointer
    # the holder never held. Exact int/str and other opaque
    # tokens pass through unchanged, and the unselected
    # slot stays unread.
    if isinstance(pointer, (int, str, float, complex)) and \
            type(pointer) not in (int, str):
        raise TypeError("pointer must be an exact qword or opaque token")
    if _is_null_qword(control):
        return pointer, None, None
    if type(control) is not ControlBlock:
        raise TypeError("control must be an exact ControlBlock")
    # Both arms reach 0x5d50426 only after testing the copied control.
    global_byte = _word(global_byte, 0xFF, "global_byte")
    control.count = (_word(_field(control, "count", "control"),
                           MASK32, "count") + 1) & MASK32
    return pointer, control, ("lock" if global_byte == 0 else "plain")
