"""Python model of node #115's +0x70 incrementer leaf at 0x5d8d0b0.

RE-001 work item: research/work-items/RE-001-incrementer-115/.

The leaf is 14 bytes (endbr64, mov, add, mov, ret). It takes an
object in rdi, reads the dword at obj+0x70, adds 1 to it as a
32-bit quantity, stores the result back at obj+0x70, and returns
the new value in eax. It makes no calls and writes nothing else.
The addition wraps modulo 2**32: a field holding 0xFFFFFFFF
becomes 0, and the returned value is 0 in that case.

The leaf is the fourth operation on the same +0x70 field whose
getter (0x5d8d0c0) and unsigned-max raiser (0x5d8d0d0) are mapped
by open PR #2397; those two leaves are
referenced here, not re-claimed. The incrementer's only direct
call site in the binary (whole-file census, reproduced by the
packet's census.py) is 0x5d69d70, on the null arm of the caller
0x5d69a00..0x5d6a6d9: the caller first calls the lookup routine
0x5d8cf70 and, when that call returns zero, takes the null arm,
prepares a stack object, calls the incrementer with
rdi = qword at [qword at [r13+0x68] + 0x40], and stores the
returned value at [rbp-0x540]. When the lookup returns nonzero
the caller falls through past the null-arm jump and never calls
the incrementer on that path.

The object is represented as a dict mapping byte offsets to
integer field values. A missing field raises ValueError; the
binary would simply read whatever bytes lie at that address, so
a missing field is a modelling gap, not a binary behavior. The
+0x70 value is masked to 32 bits, matching the mov width.

NOT claimed: what the objects or their +0x70 field denote, the
lookup routine's own semantics, the caller semantics beyond the
recorded site (including the stack-object preparation and the
taken path's later calls), or what the caller does with the
stored value afterwards -- a whole-function scan shows the
[rbp-0x540] slot is never read again inside the caller function.
"""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _native(value, mask, label):
    # Register/memory operands are exact-width integers: mask genuine
    # ints to the native width, but refuse bool/non-integer inputs
    # instead of letting True/False/0.0 alias a dword/qword value.
    # An int subclass is refused for the same reason: its __and__
    # could spell the +0x70 dword as a different value (so the leaf
    # writes back a wrong increment) or spell the lookup qword as
    # zero/nonzero against its face value (so the site increments
    # on the taken arm, or skips the null arm's increment).
    if type(value) is not int:
        raise ValueError("%s is not an integer value" % label)
    return value & mask


def _field70(obj):
    # The object is documented as a plain dict mapping byte offsets to
    # field values. Without this gate a list aliases it (a list holding
    # the value 0x70 somewhere passes the ``in`` test and takes the
    # store at index 0x70), a dict subclass can spell the field through
    # its own __getitem__/__setitem__, and a float key 112.0 hashes and
    # compares equal to the offset, so the field is read and written
    # under a key that is not the offset.
    if type(obj) is not dict:
        raise ValueError("obj must be an exact dict")
    if not any(type(key) is int and key == 0x70 for key in obj):
        raise ValueError("missing +0x70 field")
    return _native(obj[0x70], MASK32, "field +0x70")


def _pinned(name, expected):
    # MASK32 is the dword width of the obj+0x70 field the 0x5d8d0b0 leaf
    # increments and stores back, and MASK64 the qword width of the
    # lookup result whose zero test picks the site arm: rebound or
    # deleted, another field or lookup width passed as the recorded
    # incrementer.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK32', 0xffffffff)
    _pinned('MASK64', 0xffffffffffffffff)

def increment_field70(obj):
    """Apply the 0x5d8d0b0 leaf to obj; return the new +0x70 value."""
    _pinned_constants()
    new_value = (_field70(obj) + 1) & MASK32
    obj[0x70] = new_value
    return new_value


def site_disposition(obj, lookup_result):
    """Model the sole site's branch: lookup zero -> increment + store.

    Returns the value stored at the caller's stack slot on the
    null arm, or None on the taken arm (no increment, no store).
    The stack slot itself is modelled as the returned value; the
    binary stores it at [rbp-0x540] and never reads it again in
    the caller function.
    """
    _pinned_constants()
    if _native(lookup_result, MASK64, "lookup result") == 0:
        return increment_field70(obj)
    return None
