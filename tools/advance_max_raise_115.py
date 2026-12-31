"""Python model of node #115's twin field-raise leaves at 0x5f6f400
(advance-past) and 0x5f6f430 (max-store).

RE-001 work item: research/work-items/RE-001-advance-max-field-raise-115/.
Both leaves take (obj, value) in (rdi, rsi) and return void. All
comparisons are unsigned 64-bit; all arithmetic wraps mod 2**64.
The advance leaf stores value + 1 at obj+0xd8 exactly when
value >= the current qword there, else stores nothing. The max leaf
stores value at obj+0xe0 exactly when the current qword there is
below value, else stores nothing. Neither leaf touches the other's
field, makes calls, or reads anything else.
"""

MASK64 = (1 << 64) - 1


def _u64(value, label):
    # The incoming value arrives in rsi and the current field is a
    # qword at obj+0xd8/+0xe0, so both are read at unsigned 64-bit
    # width: bits above bit 63 (or a sign representation) never
    # participate. Bool/non-integer inputs are still refused, and
    # so is an int subclass: a qword field holds an exact integer.
    if type(value) is not int:
        raise ValueError("%s is not an unsigned 64-bit value: %r"
                         % (label, value))
    # MASK64 is the leaves' qword width: rebound to a byte
    # mask, the comparison and store truncated both operands
    # (value 0x100 read as 0) instead of raising at qword width.
    if type(globals().get("MASK64")) is not int or globals().get("MASK64") != (1 << 64) - 1:
        raise ValueError("advance/max mask constant is not the qword mask")
    return value & MASK64


def _exact_obj(obj, offsets):
    # The object is the documented plain dict keyed by field
    # offset: a dict subclass spells the field it yields through
    # __contains__/__getitem__, a list/string crashes raw on the
    # membership read, and a float key (216.0) hash-equals offset
    # 0xd8 without being it, so the store would land under a key
    # no field read names.
    if type(obj) is not dict:
        raise ValueError("obj must be an exact dict")
    for offset in offsets:
        if not any(type(key) is int and key == offset for key in obj):
            raise ValueError("obj is missing field %#x" % offset)
    return obj


def advance_past(obj, value):
    """Apply the 0x5f6f400 rule to a mapping keyed by field offset.

    Raises ValueError when field 0xd8 is absent, so a caller cannot
    silently model a partially known object.
    """
    _exact_obj(obj, (0xD8,))
    value = _u64(value, "value")
    if value >= _u64(obj[0xD8], "field 0xd8"):
        obj[0xD8] = (value + 1) & MASK64


def max_store(obj, value):
    """Apply the 0x5f6f430 rule to a mapping keyed by field offset.

    Raises ValueError when field 0xe0 is absent, so a caller cannot
    silently model a partially known object.
    """
    _exact_obj(obj, (0xE0,))
    value = _u64(value, "value")
    if _u64(obj[0xE0], "field 0xe0") < value:
        obj[0xE0] = value


def shared_caller_sequence(obj, value_max, value_adv1, value_adv2):
    """Apply the shared caller (0x5f9daf0) triple in order: max-store
    with value_max, then advance-past with value_adv1, then
    advance-past with value_adv2, all on the same object.
    """
    # Validate both fields and all three values before the first
    # store, so a refusal leaves the object untouched instead of
    # applying the max-store and first advance first.
    _exact_obj(obj, (0xD8, 0xE0))
    _u64(obj[0xD8], "field 0xd8")
    _u64(obj[0xE0], "field 0xe0")
    _u64(value_max, "value")
    _u64(value_adv1, "value")
    _u64(value_adv2, "value")
    max_store(obj, value_max)
    advance_past(obj, value_adv1)
    advance_past(obj, value_adv2)
