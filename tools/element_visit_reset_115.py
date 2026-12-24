"""Python model of node #115's element-visit-and-reset routine at 0x5f6eac0.

RE-001 work item: research/work-items/RE-001-element-visit-reset-115/.
The routine takes an object pointer in rdi and returns void. It
reads begin from obj+0x08 and end from obj+0x10, stores 0 at
obj+0x00 at once (also on the empty path), then, for a
0x180-step-aligned nonempty range, calls the 0x5d516f0 callee once
per element pointer begin + k * 0x180 in increasing order, the
callee's return discarded, and finally stores the original begin
at obj+0x10, so the range is empty. The qword at obj+0x08 is never
written. The callee's own semantics are not modelled; the caller
supplies it as a function taking one element pointer.

The site helpers model only the two call sites: site 1
(0x5f76388) passes the loaded pointer plus 0x18, but only when
that pointer is nonzero, after zeroing the byte at the unshifted
pointer + 0x321; site 2 (0x5fa1796) passes the object at
[rsp + 0x30]. Its empty arm tests the byte
at [rsp + 0x70]. The loop exit bypasses this test.
An unaligned or inverted range raises instead of being silently
modelled, because the literal loop advances by 0x180 until the
cursor equals end.
"""

MASK64 = (1 << 64) - 1
STEP = 0x180


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _check_exact_offsets(obj):
    for offset in (0x00, 0x08, 0x10):
        if not any(type(key) is int and key == offset for key in obj):
            raise ValueError("obj is missing field %#x" % offset)


def _pinned(name, expected):
    # MASK64 is the 64-bit width begin/end and both site pointers are
    # read at, and STEP the 0x180 element stride the 0x5f6eac0 loop
    # advances by: rebound or deleted, ranges truncated or aliased
    # empty, a range that is not a whole number of elements was
    # accepted, and visits landed on pointers inside other elements.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK64', 0xffffffffffffffff)
    _pinned('STEP', 0x180)

def element_visit_reset(obj, visit):
    """Apply the 0x5f6eac0 rule.

    ``obj`` maps field offsets to values; 0x00, 0x08 and 0x10 are
    required. The first is write-only. Raises ValueError when any of them is absent, or
    when the range is not a non-negative multiple of 0x180.
    ``visit`` is called once per element pointer, in increasing
    order, and its return value is discarded. Returns the list of
    visited element pointers. Mutates ``obj``: 0x00 becomes 0 and
    0x10 becomes the original begin; 0x08 is untouched.
    """
    # Exact dict only: a subclass can lie through
    # __contains__/__getitem__ about the range and swallow the
    # 0x00/0x10 stores through __setitem__, so the reset would
    # report visits while the object still holds the old range.
    _pinned_constants()
    if type(obj) is not dict:
        raise ValueError("obj must be an exact dict")
    # Exact offset keys only: False/0.0, 8.0 and 16.0 hash-equal
    # 0x00/0x08/0x10, and an int-subclass key spells an offset
    # without being it, so membership alone would let a non-offset
    # key alias the field the routine reads or stores.
    _check_exact_offsets(obj)
    begin = _exact_int(obj[0x08], "begin") & MASK64
    end = _exact_int(obj[0x10], "end") & MASK64
    # Validate before any write: an unaligned/inverted range raises
    # instead of being modelled, and must not leave field 0 already
    # zeroed behind the exception. On a valid range field 0 is still
    # stored before the first visit, as the routine does.
    if begin != end and (end < begin or (end - begin) % STEP != 0):
        raise ValueError("range is not a non-negative multiple of 0x180")
    # A non-callable visit on a non-empty range must refuse before
    # field 0 is zeroed, not after: the TypeError would otherwise
    # leave the object half-reset (0x00 stored, 0x10 never reset).
    # On the empty range visit is never called, so it stays unread.
    if begin != end and not callable(visit):
        raise ValueError("visit must be callable on a non-empty range")
    obj[0x00] = 0
    if begin == end:
        return []
    visited = []
    cursor = begin
    while cursor != end:
        visit(cursor)
        visited.append(cursor)
        cursor = (cursor + STEP) & MASK64
    # The visit callback can respell a field under a hash-equal
    # non-offset key (0.0/16.0 or an int subclass): the final
    # obj[0x10] store would then land under that alias and the
    # zeroed 0x00 would be gone, yet success was reported.
    # Re-check the exact offsets before the reset store.
    _check_exact_offsets(obj)
    obj[0x10] = begin
    return visited


def site1_call_arg(loaded_pointer, *, store_byte=None):
    """Return the argument at 0x5f76388 or None for the null branch.

    A supplied store_byte(address, value) observes the write at
    0x5f7637d before the caller adds 0x18. Addresses are qwords.
    """
    _pinned_constants()
    pointer = _exact_int(loaded_pointer, "loaded_pointer") & MASK64
    if pointer == 0:
        return None
    if store_byte is not None:
        # Read only on the nonzero arm; the null branch above
        # never touches it, callable or not.
        if not callable(store_byte):
            raise ValueError("store_byte must be callable")
        store_byte((pointer + 0x321) & MASK64, 0)
    return (pointer + 0x18) & MASK64


def site2_call_arg(stack_object, *, empty_arm_byte=None):
    """Return the argument at 0x5fa1796 or None if the empty arm skips it.

    Supply [rsp + 0x70] for the edge from 0x5fa15ba to 0x5fa1786.
    The loop exit at 0x5fa15dc goes straight to the qword load at
    0x5fa1791. Omit the byte for this path.
    """
    _pinned_constants()
    if empty_arm_byte is not None and _exact_int(empty_arm_byte, "empty_arm_byte") & 0xff:
        return None
    return _exact_int(stack_object, "stack_object") & MASK64
