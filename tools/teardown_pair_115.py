"""Python model of node #115's storage-release leaf at 0x5f78000 and
container-clear leaf at 0x5f78030.

RE-001 work item: research/work-items/RE-001-teardown-pair-115/.
The release leaf takes an object in rdi, reads the qword at obj+0x00
(begin) and the qword at obj+0x10 (capacity end), and, when begin is
nonzero, tail-jumps to operator delete with (begin, capacity - begin)
wrapping mod 2**64; a zero begin returns at once with no delete. The
leaf itself writes nothing: the object's fields are left exactly as
they were. The clear leaf takes an object in rdi, stores zero at
obj+0x00 when that qword is nonzero, then reads the qwords at
obj+0x190 (begin) and obj+0x198 (end) and, when they differ, stores
begin at obj+0x198, so the sub-container at +0x190 is emptied while
its capacity qword at +0x1a0 is never touched. Neither leaf makes
any other call, and neither leaf's meaning for the fields beyond
the offsets read and written is claimed.
"""

MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    # Exact int only: an int subclass can spell one value and
    # make __and__ report another qword entirely.
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _exact_obj(obj):
    # Objects are plain dicts: a subclass overriding
    # __contains__/__getitem__/__setitem__ can fabricate fields
    # and drop the clear leaf's stores.
    if type(obj) is not dict:
        raise ValueError("obj must be an exact dict, got %r" % (obj,))
    return obj


def _exact_deletes(deletes):
    if type(deletes) is not list:
        raise ValueError("deletes must be an exact list, got %r" % (deletes,))
    return deletes


def _validate_clear(obj):
    _exact_obj(obj)
    if 0x00 not in obj or 0x190 not in obj or 0x198 not in obj:
        raise ValueError("obj is missing field 0x00, 0x190 or 0x198")
    return (_qword("field_0x00", obj[0x00]),
            _qword("begin", obj[0x190]),
            _qword("end", obj[0x198]))


def _apply_clear(obj, values):
    field_0, begin, end = values
    if field_0 != 0:
        obj[0x00] = 0
    if begin != end:
        obj[0x198] = begin
    return obj


def release_storage(obj):
    """Apply the 0x5f78000 rule.

    Returns (begin, size) for the sized delete the leaf tail-jumps
    to, or None when begin is zero and the leaf returns at once.
    Raises ValueError when a field the leaf reads is absent, so a
    caller cannot silently model a partially known object. The
    object mapping itself is never mutated: the leaf writes nothing.
    """
    _exact_obj(obj)
    if 0x00 not in obj or 0x10 not in obj:
        raise ValueError("obj is missing field 0x00 or 0x10")
    begin = _qword("begin", obj[0x00])
    if begin == 0:
        return None
    return (begin, (_qword("capacity_end", obj[0x10]) - begin) & MASK64)


def clear_container(obj):
    """Apply the 0x5f78030 rule in place.

    Raises ValueError when a field the leaf reads or writes is
    absent. Returns the object mapping, for chaining.
    """
    return _apply_clear(obj, _validate_clear(obj))


def cleanup_sequence(first, middle, third, deletes):
    """Apply the 0x5f7f280 cleanup order: release the first object,
    clear the middle object, then release the third object, in that
    order, appending each sized delete to ``deletes``.

    This models only the three leaf calls and their order in that
    function; the function's wider behavior is not claimed.
    """
    # Validate every leaf before any append/clear, so a refused
    # sequence leaves deletes and middle exactly as they were.
    _exact_deletes(deletes)
    first_result = release_storage(first)
    middle_values = _validate_clear(middle)
    third_result = release_storage(third)
    if first_result is not None:
        deletes.append(first_result)
    _apply_clear(middle, middle_values)
    if third_result is not None:
        deletes.append(third_result)


def landing_sequence(shared, cleared, slot8_zero, deletes):
    """Apply the 0x5f7ede0 landing-pad order: release the shared
    object, then, only when ``slot8_zero`` (the qword at the
    caller's stack slot 0x8(%rsp) is zero), clear the second object
    and release the shared object a second time, appending each
    sized delete to ``deletes``.

    The surrounding exception-handling calls (__cxa_begin_catch,
    __cxa_rethrow) and the nonzero-slot arm are not modelled; only
    the leaf calls and their order are.
    """
    _exact_deletes(deletes)
    if type(slot8_zero) is not bool:
        raise ValueError("slot8_zero must be an exact bool, got %r"
                         % (slot8_zero,))
    result = release_storage(shared)
    # On the zero arm validate cleared before the first append;
    # on the nonzero arm cleared stays unread, as before.
    cleared_values = _validate_clear(cleared) if slot8_zero else None
    if result is not None:
        deletes.append(result)
    if slot8_zero:
        _apply_clear(cleared, cleared_values)
        if result is not None:
            deletes.append(result)
