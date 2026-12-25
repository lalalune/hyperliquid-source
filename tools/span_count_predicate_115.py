"""Python model of node #115's span-count predicate at 0x5f6ea90.

RE-001 work item: research/work-items/RE-001-span-count-predicate-115/.
The predicate takes an object pointer in rdi, reads the qwords at
obj+0x00, obj+0x08 and obj+0x10, and returns 1 exactly when the
qword at obj+0x00 equals ((qword at obj+0x10 minus qword at
obj+0x08, arithmetic-shifted right by 7) multiplied, modulo 2**64,
by 0xAAAAAAAAAAAAAAAB). It makes no call and writes nothing. No
meaning for the fields beyond that rule is claimed.

The site disposition helper models the sole call site at
0x5fa159d only: the caller loads the object from [rsp+0x30],
calls the predicate, and on a zero result jumps straight to the
shared cleanup block at 0x5fa129c, skipping the loop and the
follow-up call. On a nonzero result it loads begin from
[rbx+0x20] and end from [rbx+0x28]; an empty range reaches the
0x5fa1786 arm (follow-up call when the stack byte at [rsp+0x70]
is zero, otherwise the 0x5fa1674 block), and a nonempty range
enters the loop whose head issues the virtual call at slot +0x18
and whose back edge advances by 0x180 until the cursor reaches
the stored end, after which the caller issues the follow-up call
to 0x5f6eac0 on the same object and then jumps to cleanup. The
per-iteration post-call block beyond the loop head call is not
modelled; the step count is the head/back-edge arithmetic, which
assumes the range is 0x180-step-aligned, and an unaligned or
inverted range raises instead of being silently modelled.
"""

MASK64 = (1 << 64) - 1
MAGIC = 0xAAAAAAAAAAAAAAAB
STEP = 0x180


def _require_constants(mask=False, magic=False, step=False):
    # The mask/magic/step are the routine's own: a rebound or
    # deleted module constant silently changed the predicate
    # product or the loop step (or crashed raw with NameError),
    # so pin each where it is read. Arms that never read a
    # constant (the cleanup disposition) stay unread.
    if mask and (type(globals().get("MASK64")) is not int or
                 globals().get("MASK64") != (1 << 64) - 1):
        raise ValueError("span mask is not the qword mask")
    if magic and (type(globals().get("MAGIC")) is not int or
                  globals().get("MAGIC") != 0xAAAAAAAAAAAAAAAB):
        raise ValueError("span magic is not the routine's magic")
    if step and (type(globals().get("STEP")) is not int or
                 globals().get("STEP") != 0x180):
        raise ValueError("span step is not the loop step")


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def span_count_predicate(obj):
    """Apply the 0x5f6ea90 rule.

    ``obj`` maps field offsets to values; 0x00, 0x08 and 0x10
    are all read. Raises ValueError when any of them is absent,
    so a caller cannot silently model a partially known record.
    Returns 1 for a match, 0 otherwise.
    """
    # obj is a plain dict mapping byte offsets to fields: a list
    # holding 0/8/16 passes a bare `in` test and then indexes by
    # position, a dict subclass can spell fields through its own
    # __getitem__, and float keys 0.0/8.0/16.0 hash-equal the
    # offsets without being them.
    # Static refusal: never render the refused object, whose
    # __repr__ may itself raise instead of the documented
    # ValueError. The key set is pinned exactly too: a foreign
    # extra offset (or a hash-equal float/bool key beside the
    # real ones) hid beside the three modelled qwords.
    if type(obj) is not dict:
        raise ValueError("obj must be an exact dict")
    if len(obj) != 3 or {key for key in obj if type(key) is int} != \
            {0x00, 0x08, 0x10}:
        raise ValueError("obj is not the exact modelled record")
    _require_constants(mask=True, magic=True)
    first = _exact_int(obj[0x00], "field 0x00") & MASK64
    begin = _exact_int(obj[0x08], "field 0x08") & MASK64
    end = _exact_int(obj[0x10], "field 0x10") & MASK64
    raw = (end - begin) & MASK64
    signed = raw - (1 << 64) if raw >> 63 else raw
    shifted = signed >> 7
    product = (shifted * MAGIC) & MASK64
    return 1 if product == first else 0


def loop_steps(begin, end):
    """Head/back-edge step count for the site's element loop.

    The cursor starts at ``begin`` and advances by 0x180 per pass
    until it equals ``end``. Raises ValueError for an empty,
    inverted or unaligned range, whose loop behaviour is not
    claimed here.
    """
    # Begin/end are the qwords at [rbx+0x20]/[rbx+0x28] and the
    # cursor is a qword, so read both at 64-bit width exactly as
    # site_disposition does: bits above bit 63 never participate.
    _require_constants(mask=True, step=True)
    begin = _exact_int(begin, "begin") & MASK64
    end = _exact_int(end, "end") & MASK64
    if end <= begin:
        raise ValueError("loop_steps needs a nonempty range")
    span = end - begin
    if span % STEP != 0:
        raise ValueError("range is not 0x180-step-aligned")
    return span // STEP


def site_disposition(pred, begin, end, stack70):
    """Model the 0x5fa159d site's result disposition.

    Returns "cleanup" when the predicate is false (the caller
    jumps to 0x5fa129c at once); "followup" when the range is
    empty and the stack byte is zero (the caller calls 0x5f6eac0
    on the same object, then cleanup); "block-0x5fa1674" when
    the range is empty and the stack byte is nonzero; and
    "loop:<n>:followup" when the range is nonempty, where <n>
    is the head/back-edge step count.
    """
    # Native widths: the result is tested as %al (test %al,%al
    # at 0x5fa15a2), the stack flag as a byte (cmpb $0,0x70(%rsp)
    # at 0x5fa1786), and begin/end as qwords (cmp %rax,%r12 at
    # 0x5fa15b7), so mask each input to the width the binary
    # actually reads before comparing.
    # Arm-only reads stay unread: a zero %al jumps to cleanup
    # before begin/end/stack70 are touched, and the stack byte
    # is only compared on the empty-range arm.
    if _exact_int(pred, "pred") & 0xFF == 0:
        return "cleanup"
    _require_constants(mask=True)
    begin = _exact_int(begin, "begin") & MASK64
    end = _exact_int(end, "end") & MASK64
    if begin == end:
        stack70 = _exact_int(stack70, "stack70")
        return "followup" if stack70 & 0xFF == 0 else "block-0x5fa1674"
    return "loop:%d:followup" % loop_steps(begin, end)
