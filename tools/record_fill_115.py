"""Model RocksDB VersionSet::LogAndApplyCFHelper at node #115 0x5f6eb50.

RE-001-record-fill-115 covers the caller and control flow.
RE-002-node115-rocksdb-record-fill-order ties the routine and its
one callee to published source sections. The oracle models the
GetMaxColumnFamily call with the pointer loaded from src+0x40.
The second argument passes the edit to the observer for testing.
"""

from collections.abc import Mapping, MutableMapping

MASK8 = (1 << 8) - 1
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _read_field(mapping, offset, name):
    # A dict subclass may fabricate absent fields instead of
    # raising KeyError: defaultdict auto-inserts its default and
    # Counter returns 0, so a missing field was modelled as a
    # known zero. Probe the underlying dict storage directly:
    # dict.__contains__ neither fetches the value (single-load
    # reads stay single) nor runs an overridden __contains__.
    # Non-dict mappings keep the KeyError contract below.
    if isinstance(mapping, dict) and \
            not dict.__contains__(mapping, offset):
        raise ValueError("%s is missing field %#x" % (name, offset))
    # A Mapping may implement membership by fetching the value.
    try:
        value = mapping[offset]
    except KeyError:
        raise ValueError("%s is missing field %#x" % (name, offset)) from None
    return _exact_int(value, "%s field %#x" % (name, offset))


def record_fill(src, dst, ptr_qword, oracle):
    """Apply the 0x5f6eb50 rule in place.

    ``src`` and ``dst`` map field offsets to values; byte fields
    hold 0/1 (or any nonzero byte value for the gate), qword fields
    hold ints, and dst+0x60 holds the 32-bit value the callee
    returned. ``ptr_qword`` is the qword at [rdx]. ``oracle`` is
    called only on the nonzero-gate arm, with (src+0x40, dst).
    Fields are read at native width: the gate is one byte
    (cmpb at 0x5f6eb66) and the copied/passed values are qwords,
    so out-of-range bits are truncated, not seen by the routine.
    Raises ValueError when a field the routine reads or writes is
    absent, so a caller cannot silently model a partially known
    record; a defaultdict/Counter operand does not fabricate the
    absent field as zero. Every operand the routine actually reads (the copied
    qwords, the gate byte, src+0x40 on the taken arm, and the
    callee's 32-bit return) must be an exact integer: bool and
    non-integer values are rejected with ValueError rather than
    aliasing a native operand or raising TypeError. Operands on
    the untaken arm stay unread. Returns the destination mapping,
    for chaining.
    """
    # Documented mappings only: a long list/tuple spells the
    # field offsets through positional indexing (src[0xd8] is
    # just element 216), so a sequence was filled as if it were
    # the record, and a tuple dst crashed raw on the first store
    # after the snapshot reads.
    if not isinstance(src, Mapping) or \
            not isinstance(dst, MutableMapping):
        raise ValueError("src and dst must be mappings")
    # Read operands once in load order. Validate before committing
    # stores so malformed mappings still leave the edit untouched.
    next_file = _read_field(src, 0xD8, "src") & MASK64
    sequence = _exact_int(ptr_qword, "ptr_qword") & MASK64
    gate = _read_field(dst, 0x134, "dst") & MASK8
    required = (0x58, 0x7C, 0x7F, 0x70)
    if gate:
        # The callee is read only on the nonzero-gate arm: a
        # non-callable must refuse before any store lands,
        # rather than half-filling the edit and rolling it
        # back through the destination's own __setitem__.
        # The zero-gate arm leaves it unread.
        if not callable(oracle):
            raise ValueError("oracle must be callable")
        families = _read_field(src, 0x40, "src") & MASK64
        required += (0x7D, 0x60)
    # The callee return can only be validated after the call, and
    # the call must observe the unconditional stores, so snapshot
    # every field this routine writes and roll them back if the
    # call or its return is refused: a malformed callee result
    # must not leave the edit half-filled either.
    # Snapshot each required field with a single load: a
    # membership probe first would read every field twice
    # (Mapping.__contains__ fetches), so a destination whose
    # values change between reads could spell the rollback
    # values the refused call then restores.
    saved = {}
    for offset in required:
        # Same fabrication guard as _read_field: a defaultdict or
        # Counter dst must not invent a required field (or insert
        # it) during the snapshot.
        if isinstance(dst, dict) and \
                not dict.__contains__(dst, offset):
            raise ValueError(
                "dst is missing field %#x" % offset)
        try:
            saved[offset] = dst[offset]
        except KeyError:
            raise ValueError(
                "dst is missing field %#x" % offset) from None
    try:
        dst[0x58] = next_file
        dst[0x7C] = 1
        dst[0x7F] = 1
        dst[0x70] = sequence
        if gate:
            result = _exact_int(oracle(families, dst),
                                "callee return value")
            dst[0x7D] = 1
            dst[0x60] = result & MASK32
    except BaseException:
        for offset, value in saved.items():
            dst[offset] = value
        raise
    return dst
