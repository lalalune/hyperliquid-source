"""Model of node #115 routine 0x5d509c0: teardown of one record.

The routine takes one argument, the record pointer in rdi, and
reads exactly four things:

  +0x50  flag byte: nonzero destroys the +0xc0 member first
  +0x70  second heap buffer pointer (delete[] when non-null)
  +0x80  first heap buffer pointer (delete[] when non-null)
  +0xc0  condition variable, destroyed only when the flag is nonzero

Sequence, in order: condition-variable destroy (flag-gated),
delete[] of the +0x80 pointer (null skipped), delete[] of the
+0x70 pointer (null skipped, via a tail jump to the same delete[]
entry point, so the observable effect is identical). The routine
does NOT free the record itself and writes no record slot.

The model is event-based: a record is a Record object holding the
flag byte and two buffer tokens (a token string, or a null qword
-- None, or an exact int wrapping to 0 at 64-bit width -- for a
null pointer). teardown_record returns the ordered event list:
("condition_variable", "destroy") and/or ("delete_array", offset,
token). It raises on a flag byte outside 0..255 or on a non-string
buffer token, as model safety properties, not binary claims (the
binary's behaviour on dangling pointers is not claimed).
"""

FLAG_OFFSET = 0x50
SECOND_BUFFER_OFFSET = 0x70
FIRST_BUFFER_OFFSET = 0x80
CONDITION_VARIABLE_OFFSET = 0xC0
MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # The +0x80/+0x70 buffer slots are qword pointers: an exact-int
    # spelling wrapping to 0 is the same null the delete[] test
    # skips, not a live buffer. Token strings stay live.
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _byte(name, value):
    """Read the +0x50 flag at native byte width."""
    # Exact int only: an int subclass lying through __and__
    # could mask a nonzero flag byte to zero, skipping the
    # condition-variable destroy the flag gates.
    if type(value) is not int:
        raise ValueError("%s must be a byte value" % name)
    return value & 0xFF


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted slot.

    A field deleted after construction used to crash with a raw
    AttributeError instead of the ValueError/TypeError refusal
    every other malformed spelling gets. Only the field actually
    read is checked, so the unread name label stays unread.
    """
    try:
        return object.__getattribute__(obj, name)
    except AttributeError:
        raise ValueError("%s is missing field %r" % (label, name)) from None


class Record:
    """One record as the routine sees it. ``name`` is a test label."""

    def __init__(self, name, flag=0, buffer_80=None, buffer_70=None):
        flag = _byte("flag", flag)
        for token in (buffer_80, buffer_70):
            if not _is_null_qword(token) and type(token) is not str:
                raise TypeError("buffer token must be a string or None")
        self.name = name
        self.flag = flag
        self.buffer_80 = None if _is_null_qword(buffer_80) else buffer_80
        self.buffer_70 = None if _is_null_qword(buffer_70) else buffer_70


def _pinned(name, expected):
    # FLAG_OFFSET, FIRST_BUFFER_OFFSET, SECOND_BUFFER_OFFSET and
    # CONDITION_VARIABLE_OFFSET are the +0x50 flag, +0x80/+0x70 buffer
    # and +0xc0 condition-variable slots routine 0x5d509c0 reads, and
    # MASK64 the qword width a null buffer spelling wraps at: rebound or
    # deleted, another offset or width passed as the recorded teardown.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('FLAG_OFFSET', 0x50)
    _pinned('SECOND_BUFFER_OFFSET', 0x70)
    _pinned('FIRST_BUFFER_OFFSET', 0x80)
    _pinned('CONDITION_VARIABLE_OFFSET', 0xc0)
    _pinned('MASK64', 0xffffffffffffffff)

def teardown_record(record):
    """Return the ordered teardown events for ``record``.

    The record object is left unchanged: the routine writes no
    record slot and never frees the record itself.
    """
    # Exact Record only: a subclass lying through properties
    # could spell the +0x50 flag or the +0x80/+0x70 buffer
    # tokens the record does not hold, inventing or skipping
    # the condition-variable destroy and the delete[] arms.
    _pinned_constants()
    if type(record) is not Record:
        raise TypeError("record must be a Record (the binary reads"
                        " +0x50 immediately, so a null record is not"
                        " a defined input)")
    # Re-read the slots at native width/shape: fields stored
    # after construction get the same exactness as at init,
    # all before any event is emitted.
    flag = _byte("flag", _field(record, "flag", "Record"))
    buffer_80 = _field(record, "buffer_80", "Record")
    buffer_70 = _field(record, "buffer_70", "Record")
    for token in (buffer_80, buffer_70):
        if not _is_null_qword(token) and type(token) is not str:
            raise TypeError("buffer token must be a string or None")
    events = []
    if flag != 0:
        events.append(("condition_variable", "destroy"))
    if not _is_null_qword(buffer_80):
        events.append(("delete_array", FIRST_BUFFER_OFFSET,
                       buffer_80))
    if not _is_null_qword(buffer_70):
        events.append(("delete_array", SECOND_BUFFER_OFFSET,
                       buffer_70))
    return events
