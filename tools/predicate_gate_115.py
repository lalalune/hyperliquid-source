"""Python model of node #115's predicate gate 0x5f132a0/0x5f132c0.

Implements the semantics pinned by research/work-items/RE-001-predicate-gate-115:
the flag-gated compare at 0x5f132a0, the two-stage gate at 0x5f132c0 that
tail-delegates to it, the getter at 0x5eeb460 that exposes the compare,
and the branch direction each confirmed consumer takes on the result
byte (only its low 8 bits are tested: 256 takes the zero arm).

A record is a dict with keys: link_value (unsigned 64-bit at the linked
record's +0x10, or None when the link is absent), value (signed 32-bit at
+0x10), threshold (signed 32-bit at +0x04), flag (unsigned byte at +0x15).
"""

MASK64 = (1 << 64) - 1


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact integer")
    return value


def _exact_dict(value, name, keys=()):
    # A record is the documented plain dict: a dict subclass
    # spells flag/value/threshold/link_value through __getitem__
    # (the same record can answer a different value on the
    # gate's tail reload), a non-mapping faults raw on the field
    # loads, and a missing field crashed with KeyError instead
    # of refusing. Only the fields the caller actually reads
    # are required, so unread arms stay unread.
    if type(value) is not dict:
        raise ValueError(f"{name} must be an exact dict")
    for key in keys:
        if not any(type(k) is str and k == key for k in value):
            raise ValueError(f"{name} is missing field {key}")
    return value


def _s32(value):
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def _pinned(name, expected):
    # MASK64 is the qword width the 0x5f132c0 gate compares the linked
    # record value at against the sign-extended own value before tail-
    # delegating to the 0x5f132a0 compare: rebound or deleted, another
    # link width passed as the recorded gate.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK64', 0xffffffffffffffff)

def flag_compare(record):
    """The 0x5f132a0 window. Returns a byte value (0..255)."""
    _pinned_constants()
    _exact_dict(record, "record", ("flag", "value"))
    flag = _exact_int(record["flag"], "flag") & 0xFF
    value = _s32(_exact_int(record["value"], "value"))
    if flag != 0 and value > 0:
        return flag
    # The signed jg at 0x5f132b1 skips the +0x04 load, so the
    # threshold field is required only on this compare arm.
    _exact_dict(record, "record", ("threshold",))
    threshold = _s32(_exact_int(record["threshold"], "threshold"))
    return 1 if threshold <= value else 0


def gate(record):
    """The 0x5f132c0 window. Returns a byte value (0..255)."""
    _pinned_constants()
    _exact_dict(record, "record", ("link_value", "value"))
    link_value = record["link_value"]
    if link_value is None:
        raise ValueError("gate dereferences record + 0x08 with no guard")
    own64 = _s32(_exact_int(record["value"], "value")) % (1 << 64)
    if own64 != (_exact_int(link_value, "link_value") & MASK64):
        return 1
    return flag_compare(record)


def getter(record):
    """The 0x5eeb460 getter: (stored_byte, return_value)."""
    _pinned_constants()
    return flag_compare(record) & 0xFF, 1


def branch_gate_caller_5e8d1e6(result):
    """0x5e8d1e6 consumer: nonzero -> skip path, zero -> continue."""
    return "skip" if (_exact_int(result, "result") & 0xFF) != 0 else "continue"


def branch_compare_caller_5ddafe7(result):
    """0x5ddafe7 consumer: zero -> jump away, nonzero -> proceed."""
    return "proceed" if (_exact_int(result, "result") & 0xFF) != 0 else "away"


def branch_compare_caller_5de860e(result):
    """0x5de860e consumer: zero -> jump away, nonzero -> proceed."""
    return "proceed" if (_exact_int(result, "result") & 0xFF) != 0 else "away"
