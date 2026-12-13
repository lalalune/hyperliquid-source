"""Python model of node #115's record-fill routine at 0x5f6eb50.

RE-001 work item: research/work-items/RE-001-record-fill-115/.
The routine takes a source object in rdi, a destination record in
rsi, and a pointer in rdx to one qword. It always copies the qword
at src+0xd8 to dst+0x58, stores 1 in the bytes at dst+0x7c and
dst+0x7f, and stores the qword at [rdx] at dst+0x70. It then reads
the byte at dst+0x134: when that byte is zero it returns at once,
with no further call and no write to dst+0x7d or dst+0x60. When
that byte is nonzero it calls the callee at 0x5d8d0c0 with
(src+0x40, dst), then stores 1 in the byte at dst+0x7d and the
callee's 32-bit return value at dst+0x60. The callee's own
semantics are not claimed; it is modelled as an oracle. No meaning
for any field beyond the offsets read and written is claimed.
"""

MASK8 = (1 << 8) - 1
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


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
    record. Every operand the routine actually reads (the copied
    qwords, the gate byte, src+0x40 on the taken arm, and the
    callee's 32-bit return) must be an exact integer: bool and
    non-integer values are rejected with ValueError rather than
    aliasing a native operand or raising TypeError. Operands on
    the untaken arm stay unread. Returns the destination mapping,
    for chaining.
    """
    if 0xD8 not in src:
        raise ValueError("src is missing field 0xd8")
    for offset in (0x58, 0x7C, 0x7F, 0x70, 0x134):
        if offset not in dst:
            raise ValueError("dst is missing field %#x" % offset)
    _exact_int(src[0xD8], "src field 0xd8")
    _exact_int(ptr_qword, "ptr_qword")
    gate = _exact_int(dst[0x134], "dst field 0x134") & MASK8
    if gate != 0:
        # Validate the taken arm's fields before any write, so a
        # missing field raises without leaving dst half-filled.
        if 0x40 not in src:
            raise ValueError("src is missing field 0x40")
        _exact_int(src[0x40], "src field 0x40")
        for offset in (0x7D, 0x60):
            if offset not in dst:
                raise ValueError("dst is missing field %#x" % offset)
    dst[0x58] = src[0xD8] & MASK64
    dst[0x7C] = 1
    dst[0x7F] = 1
    dst[0x70] = ptr_qword & MASK64
    if gate == 0:
        return dst
    result = _exact_int(oracle(src[0x40] & MASK64, dst),
                        "callee return value")
    dst[0x7D] = 1
    dst[0x60] = result & MASK32
    return dst
