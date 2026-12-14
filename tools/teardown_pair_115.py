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
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _exact_obj(obj, required):
    """Read the sparse offset map exactly: a plain dict whose keys
    are plain int offsets (a bool/str/int-subclass key aliases the
    offset it compares equal to) and which carries every field the
    leaf reads. Extra int-offset fields stay unread, as the leaf
    never touches them."""
    if type(obj) is not dict or any(type(key) is not int
                                    for key in obj):
        raise ValueError("obj is not an exact offset map: %r" % (obj,))
    if not required.issubset(obj):
        raise ValueError("obj is missing field %s"
                         % ", ".join(hex(k) for k in
                                     sorted(required - set(obj))))
    return obj


def _exact_deletes(deletes):
    if type(deletes) is not list:
        raise ValueError("deletes is not an exact list: %r" % (deletes,))
    return deletes


def release_storage(obj):
    """Apply the 0x5f78000 rule.

    Returns (begin, size) for the sized delete the leaf tail-jumps
    to, or None when begin is zero and the leaf returns at once.
    Raises ValueError when a field the leaf reads is absent, so a
    caller cannot silently model a partially known object. The
    object mapping itself is never mutated: the leaf writes nothing.
    """
    _exact_obj(obj, {0x00, 0x10})
    begin = _qword("begin", obj[0x00])
    if begin == 0:
        return None
    return (begin, (_qword("capacity_end", obj[0x10]) - begin) & MASK64)


def clear_container(obj):
    """Apply the 0x5f78030 rule in place.

    Raises ValueError when a field the leaf reads or writes is
    absent. Returns the object mapping, for chaining.
    """
    _exact_obj(obj, {0x00, 0x190, 0x198})
    field_0 = _qword("field_0x00", obj[0x00])
    begin = _qword("begin", obj[0x190])
    end = _qword("end", obj[0x198])
    if field_0 != 0:
        obj[0x00] = 0
    if begin != end:
        obj[0x198] = begin
    return obj


def cleanup_sequence(first, middle, third, deletes):
    """Apply the 0x5f7f280 cleanup order: release the first object,
    clear the middle object, then release the third object, in that
    order, appending each sized delete to ``deletes``.

    This models only the three leaf calls and their order in that
    function; the function's wider behavior is not claimed.
    """
    _exact_deletes(deletes)
    result = release_storage(first)
    if result is not None:
        deletes.append(result)
    clear_container(middle)
    result = release_storage(third)
    if result is not None:
        deletes.append(result)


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
        raise ValueError("slot8_zero is not a bool: %r" % (slot8_zero,))
    result = release_storage(shared)
    if result is not None:
        deletes.append(result)
    if slot8_zero:
        clear_container(cleared)
        result = release_storage(shared)
        if result is not None:
            deletes.append(result)
