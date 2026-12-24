"""Python model of node #115 routine 0x5d558f0: guarded teardown.

The routine takes one object pointer, returns nothing, and frees six
fields in a fixed order. It writes nothing back to the object. The
model records the observable frees and terminal events in order; it
does not model the contents of the fields or the internals of the
release helper 0x5d350c0 (pinned by call shape only; its contract is
established in the RE-001 derived-destructor packet for the same
address).

Phase order (see the packet README for the evidence):
  1. +0xc0 refcounted pointer: null skips, else release via helper.
  2. +0x98 cell: null skips; first qword nonzero terminates the
     process (nothing after runs); first qword zero frees the cell
     with the sized delete passing (cell, 8).
  3. +0x40 condition variable: destroyed unconditionally through the
     wrapper 0x60d5470; return codes 0, 16 and 110 return, any other
     code prints a diagnostic and aborts (nothing after runs).
  4. +0x38 array: null skips, else delete[].
  5. +0x28 array: null skips, else delete[].
  6. +0x18 array: null skips, else delete[] (via a tail jump; the
     distinction from a call is not observable in the event list).
"""

MASK64 = (1 << 64) - 1


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % name)
    return value


def _signed32(value):
    value = _exact(value, "cond_code") & ((1 << 32) - 1)
    return value - (1 << 32) if value >= (1 << 31) else value


def _ptr(value, name):
    # Pointer fields are qwords: an exact-integer spelling reads
    # masked (a wide zero is null) and an exact-string token passes
    # through unchanged, as in the sibling recursive-teardown model.
    # Anything else is refused rather than read blind: an int
    # subclass or float spelling of zero would otherwise pass as a
    # non-null pointer and run a phase the null field skips.
    if value is None or type(value) is str:
        return value
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    raise ValueError("%s is not a pointer value" % name)


def _pinned(name, expected):
    # MASK64 is the qword width routine 0x5d558f0 reads the +0x98 cell's
    # first qword and the pointer fields at: rebound or deleted, a
    # nonzero cell word could mask to zero and skip the terminate phase
    # the binary runs.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK64', 0xffffffffffffffff)

def teardown(ref_c0, cell_first, cond_code, arr38, arr28, arr18):
    """Return the ordered list of observable events.

    ref_c0, arr38, arr28, arr18 are None for null, otherwise opaque
    identifiers. cell_first is None for a null cell, otherwise the
    cell's first qword. cond_code is the wrapper's destroy return
    code. An event is ("release", ref), ("sized_delete", "cell98", 8),
    ("terminate",), ("cond_destroy", code),
    ("cond_destroy_abort", code) or ("delete_array", field_name).
    """
    _pinned_constants()
    events = []
    ref_c0 = _ptr(ref_c0, "ref_c0")
    if ref_c0 is not None:
        events.append(("release", ref_c0))
    if cell_first is not None:
        if _exact(cell_first, "cell_first") & MASK64 != 0:
            events.append(("terminate",))
            return events
        events.append(("sized_delete", "cell98", 8))
    cond_code = _signed32(cond_code)
    if cond_code in (0, 16, 110):
        events.append(("cond_destroy", cond_code))
    else:
        events.append(("cond_destroy_abort", cond_code))
        return events
    for name, arr in (("38", arr38), ("28", arr28), ("18", arr18)):
        if _ptr(arr, "array " + name) is not None:
            events.append(("delete_array", name))
    return events
