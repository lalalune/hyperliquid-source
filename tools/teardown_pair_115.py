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
    """Read a field at native qword width (exact integers only).

    An int subclass can override __and__ to mask a live begin
    pointer to null (skipping the sized delete) or invent the
    capacity end the delete size is read from; a qword field
    holds an exact integer, as the sibling teardown models read
    theirs.
    """
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _exact_dict(obj, name="obj"):
    # Exact dict only: a subclass lying through __contains__/
    # __getitem__ could spell a begin/capacity qword the object
    # does not hold, and one lying through __setitem__ could
    # swallow the clear leaf's zeroing stores.
    if type(obj) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return obj


def _require_fields(obj, offsets):
    # Field offsets are exact integers: float keys (0.0/16.0/
    # 400.0/408.0) and int-subclass keys hash-equal the offsets
    # without being them, so a bare `in` test let them spell the
    # qword fields -- and the clear leaf's stores then landed
    # under the float keys, leaving no exact-offset field at all.
    for offset in offsets:
        if not any(type(key) is int and key == offset for key in obj):
            raise ValueError(
                "obj is missing field %s" % " or ".join(
                    "%#04x" % o for o in offsets))


def _exact_deletes(deletes):
    # Exact list only, checked before the first leaf runs: a
    # subclass lying through append could swallow a sized
    # delete the sequence reports as recorded.
    if type(deletes) is not list:
        raise ValueError("deletes must be an exact list")
    return deletes


def release_storage(obj):
    """Apply the 0x5f78000 rule.

    Returns (begin, size) for the sized delete the leaf tail-jumps
    to, or None when begin is zero and the leaf returns at once.
    Raises ValueError when a field the leaf reads is absent, so a
    caller cannot silently model a partially known object. The
    object mapping itself is never mutated: the leaf writes nothing.
    """
    _exact_dict(obj)
    _require_fields(obj, (0x00,))
    begin = _qword("begin", obj[0x00])
    if begin == 0:
        # The leaf returns at once on a zero begin: the
        # capacity end at +0x10 is never read on this arm, so
        # its presence is not required either (a malformed
        # capacity value there is already unread).
        return None
    _require_fields(obj, (0x10,))
    return (begin, (_qword("capacity_end", obj[0x10]) - begin) & MASK64)


def clear_container(obj):
    """Apply the 0x5f78030 rule in place.

    Raises ValueError when a field the leaf reads or writes is
    absent. Returns the object mapping, for chaining.
    """
    _exact_dict(obj)
    _require_fields(obj, (0x00, 0x190, 0x198))
    field_0 = _qword("field_0x00", obj[0x00])
    begin = _qword("begin", obj[0x190])
    end = _qword("end", obj[0x198])
    if field_0 != 0:
        obj[0x00] = 0
    if begin != end:
        obj[0x198] = begin
    return obj


def _sequence_snapshot(deletes, cleared):
    return (len(deletes),
            dict(cleared) if type(cleared) is dict else None)


def _sequence_rollback(deletes, cleared, snapshot):
    # A refused sequence must leave no partial teardown
    # behind: the deletes recorded so far and the cleared
    # object's stores are rolled back, matching the
    # side-effect-free refusal clear_container already gives.
    del deletes[snapshot[0]:]
    if snapshot[1] is not None:
        cleared.clear()
        cleared.update(snapshot[1])


def cleanup_sequence(first, middle, third, deletes):
    """Apply the 0x5f7f280 cleanup order: release the first object,
    clear the middle object, then release the third object, in that
    order, appending each sized delete to ``deletes``.

    This models only the three leaf calls and their order in that
    function; the function's wider behavior is not claimed.
    """
    _exact_deletes(deletes)
    snapshot = _sequence_snapshot(deletes, middle)
    try:
        result = release_storage(first)
        if result is not None:
            deletes.append(result)
        clear_container(middle)
        result = release_storage(third)
        if result is not None:
            deletes.append(result)
    except ValueError:
        _sequence_rollback(deletes, middle, snapshot)
        raise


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
    # The slot-8 test is a plain bool: a truthy spelling
    # ("false", 1) must not choose the clear-and-release-again
    # arm, nor a falsy one (0, None) skip it. Refuse before
    # the first leaf runs, like the exact deletes check above.
    if type(slot8_zero) is not bool:
        raise ValueError("slot8_zero must be an exact bool")
    snapshot = _sequence_snapshot(deletes, cleared)
    try:
        result = release_storage(shared)
        if result is not None:
            deletes.append(result)
        if slot8_zero:
            clear_container(cleared)
            result = release_storage(shared)
            if result is not None:
                deletes.append(result)
    except ValueError:
        _sequence_rollback(deletes, cleared, snapshot)
        raise
