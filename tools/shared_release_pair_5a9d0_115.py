#!/usr/bin/env python3
"""Model of node #115 routine 0x5d5a9d0 (FDE 0x5d5a9d0..0x5d5ab57).

Shared-release pair:

1. Counted-array phase. The count lives at holder+0x00 and the
   element base pointer at holder+0x88, with a 0x10 stride and
   the control pointer at element+0x08. The loop decrements the
   count first, then releases the element at the new count, so
   the array drains from the last element down to the first,
   ending with count 0. A zero count at entry skips the phase.
   The base pointer is unchanged and the buffer is not freed.
2. Vector phase. The vector is (begin at holder+0x90, end at
   holder+0x98), same stride and control field. The loop walks
   forward from begin to end, releasing each element's control,
   then stores begin into end, logically emptying the vector
   while leaving its buffer in place. An empty vector skips the
   loop and leaves end unchanged.

Release shape (both phases). A null control is skipped. For a
live control, the count at control+0x08 is decremented: the
flag byte at 0x64ed290 selects the form — nonzero takes the
plain decrement, zero takes the atomic decrement. When the old
count is 1, the destroy helper 0x5d35070 is called with the
control in rdi. When the count is the sentinel 0x100000001,
control+0x08 is zeroed and the virtual slots 0x10 then 0x18
are called. Element+0x00 is never read.

Inputs are abstract: a control is None (null) or an integer
count. The flag argument is True when the flag byte is nonzero
(plain decrement) and False when it is zero (atomic decrement).
"""

DESTROY_HELPER = 0x5D35070
SENTINEL = 0x100000001
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _exact(value, name, mask):
    """Read a native field at its exact integer width."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _pinned(name, expected):
    # SENTINEL/MASK64/MASK32/DESTROY_HELPER are the routine's
    # pinned sentinel, field widths and destroy-helper address:
    # rebound, a count of 1 can be spelled as the sentinel (or
    # the sentinel as a plain count), the qword/dword reads
    # compute at the wrong width -- an int-subclass mask can
    # even launder the count through __rand__ -- and the
    # reported destroy helper is whatever was stored. Checked
    # only where each is read (a null control, the sentinel
    # arm and an empty vector read none of the later ones).
    if type(globals().get(name)) is not int or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)


def _flag_byte(flag_nonzero):
    """Read the 0x64ed290 flag byte.

    The documented True/False spelling is kept; an integer
    spelling is read as the single byte the binary tests, so
    256 reads as zero (atomic) and 257 as nonzero (plain).
    """
    if isinstance(flag_nonzero, bool):
        return flag_nonzero
    return _exact(flag_nonzero, "flag byte", 0xFF) != 0


def _exact_controls(controls, name):
    # Exact list only: a subclass lying through __getitem__,
    # __iter__, __len__ or __bool__ could spell a control the
    # holder does not hold, or swallow the end reset by
    # reporting itself empty after releasing its elements.
    if type(controls) is not list:
        raise ValueError("%s must be an exact list" % name)
    return controls


def release_control(count, flag_nonzero):
    """Ordered ops for one control release.

    count: the integer at control+0x08, or None for a null
    control. flag_nonzero: True for the plain decrement path,
    False for the atomic decrement path.
    """
    if count is None:
        # Null control: the flag byte is never read on this arm.
        return [("skip_null",)]
    # control+0x08 is read as a qword for the sentinel compare
    # (mov 0x8(%rbx),%rax; cmp %r12,%rax), so mask to 64 bits
    # before comparing or reporting the old count. A bool count
    # must not alias 1 (the destroy-helper arm).
    _pinned("MASK64", (1 << 64) - 1)
    _pinned("SENTINEL", 0x100000001)
    count = _exact(count, "count", MASK64)
    if count == SENTINEL:
        return [("zero_count",), ("call_vtable_slot_0x10",),
                ("call_vtable_slot_0x18",)]
    form = ("decrement_plain" if _flag_byte(flag_nonzero)
            else "decrement_atomic")
    ops = [(form, count)]
    # The decrement itself is dword-wide (mov 0x8(%rbx),%eax /
    # lock xadd %eax, then cmp $0x1,%eax): the destroy helper
    # fires on a low dword of 1 whatever the high dword holds.
    _pinned("MASK32", (1 << 32) - 1)
    if count & MASK32 == 1:
        _pinned("DESTROY_HELPER", 0x5D35070)
        ops.append(("call_destroy_helper", DESTROY_HELPER))
    return ops


def release_counted_array(count, controls, flag_nonzero):
    """Ordered ops for the counted-array phase plus the final count.

    controls: list in element order, one entry per element
    (None for a null control, else the control's count).
    Returns (ops, final_count).
    """
    ops = []
    # holder+0x00 is a qword count (mov (%rdi),%rax;
    # sub $0x1,%rax), so read it at 64-bit width.
    _pinned("MASK64", (1 << 64) - 1)
    remaining = _exact(count, "holder count", MASK64)
    if remaining > 0:
        # Refuse a short/lying array before any release is
        # reported, rather than draining part-way and then
        # faulting on a slot the holder does not have. A zero
        # count skips the phase and leaves controls unread.
        _exact_controls(controls, "counted-array controls")
        if len(controls) < remaining:
            raise ValueError("fewer controls than holder count")
    while remaining > 0:
        remaining -= 1
        ops.extend(release_control(controls[remaining], flag_nonzero))
    return ops, remaining


def release_vector(controls, flag_nonzero):
    """Ordered ops for the vector phase plus the end-reset marker.

    controls: list in element order (None for a null control,
    else the control's count). An empty list skips the loop and
    leaves end unchanged, so no reset marker is emitted.
    """
    _exact_controls(controls, "vector controls")
    ops = []
    for control in controls:
        ops.extend(release_control(control, flag_nonzero))
    if controls:
        ops.append(("reset_end_to_begin",))
    return ops


def release_holder(count, array_controls, vector_controls, flag_nonzero):
    """Ordered ops for one holder: both phases, end to end."""
    # Validate both shapes before either phase reports a
    # release, so a lying vector cannot let the counted
    # array drain first and only then refuse.
    _pinned("MASK64", (1 << 64) - 1)
    remaining = _exact(count, "holder count", MASK64)
    if remaining > 0:
        _exact_controls(array_controls, "counted-array controls")
        if len(array_controls) < remaining:
            raise ValueError("fewer controls than holder count")
    _exact_controls(vector_controls, "vector controls")
    ops, final_count = release_counted_array(count, array_controls,
                                             flag_nonzero)
    ops.extend(release_vector(vector_controls, flag_nonzero))
    return ops, final_count
