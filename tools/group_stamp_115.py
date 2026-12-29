"""Model of node #115 group-stamp behavior (RE-001, work item
RE-001-group-stamp-115).

Windows (digest-verified node #115 binary, see the work-item packet):
  predicate 0x5f6c4e0 -- any element stamp zero?
  maximum   0x5f6c540 -- largest element stamp (unsigned)
  caller    0x5f6c5a0 -- claim the arg2+0x9e0 slot, stamp, or restore

Layout pinned by the disassembly:
  obj+0x10   signed 32-bit group count
  obj+0xa98  24-byte group entries: begin qword, end qword, third
             qword never read; elements are 8-byte pointers in
             [begin, end)
  element+0xd0  the stamp field
  arg2+0x9e0   the counter slot (qword)
  arg2+0x4fb   flag byte selecting the first log call
  obj+0xfd4    written to 1 only on the stamp path

The log callee 0x5fceda0 is recorded in the packet but not modelled:
it does not change the groups, the slot, or the flag.
"""

MASK = (1 << 64) - 1


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _u64(value):
    return _exact(value, "stamp") & MASK


def _groups(value, name):
    # groups is the list of element lists at obj+0xa98: a bytes
    # group would be scanned as its byte values, a dict group as
    # its keys, a dict/str groups value crashes the slice raw, and
    # a list subclass can spell different groups through its own
    # slicing than the entries it holds.
    # Identity, not membership: a subclass metaclass can lie in
    # __eq__ and pass a `type(value) in (list, tuple)` check, then
    # spell a zero stamp (or hide one) through its own iteration
    # or slicing while holding different entries.
    if type(value) is not list and type(value) is not tuple:
        raise ValueError("%s must be an exact list/tuple" % name)
    return value


def _s32(value):
    value = _exact(value, "count") & 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def has_zero_stamp(groups, count):
    """Predicate 0x5f6c4e0: 1 when any element in groups[0:count]
    has stamp 0, else 0. A non-positive count returns 0 without
    reading any group."""
    count = _s32(count)
    if count <= 0:
        return False
    groups = _groups(groups, "groups")
    for group in groups[:count]:
        # Checked per group in order, so a zero stamp in an earlier
        # group still short-circuits before a malformed later one.
        _groups(group, "group")
        for stamp in group:
            if _u64(stamp) == 0:
                return True
    if len(groups) < count:
        # The native predicate reads the first count groups; a model
        # that supplies fewer is missing required values, so it must
        # not silently answer for the prefix alone. A zero stamp in
        # the supplied prefix still returns True above, matching the
        # native short-circuit before the missing groups.
        raise ValueError("fewer groups than count")
    return False


def max_stamp(groups, count):
    """Maximum 0x5f6c540: the largest element stamp over
    groups[0:count] under an unsigned compare, starting from 0,
    so an empty selection yields 0."""
    result = 0
    count = _s32(count)
    if count <= 0:
        return 0
    groups = _groups(groups, "groups")
    if len(groups) < count:
        # The native maximum reads the first count groups; refusing a
        # short supply matches apply_group_stamp and the sibling
        # aggregate/distinct-sum models instead of silently taking
        # the maximum of the supplied prefix.
        raise ValueError("fewer groups than count")
    for group in groups[:count]:
        _groups(group, "group")
        for stamp in group:
            stamp = _u64(stamp)
            if result < stamp:
                result = stamp
    return result


def apply_group_stamp(count, groups, slot, flag_byte):
    """Caller 0x5f6c5a0, stated literally.

    Entry writes 1 to the slot (the previous value is discarded).
    When the flag byte is nonzero the slot is first incremented
    once (lock xadd) and a log call is made. The predicate then
    decides:

    stamp path -- groups count-1 down to 1, in that order: each
      non-empty group takes one fresh slot value (lock xadd) and
      stamps every element of the group with it; then group 0 is
      stamped per element, walking its elements in reverse order,
      one fresh slot value each. Afterwards a second log call is
      made and obj+0xfd4 is written to 1. The slot is left at its
      last incremented value.
    max path -- no element has stamp 0: the slot is written with
      max(max_stamp + 1, current slot) under an unsigned compare
      (max_stamp + 1 wraps at 64 bits). obj+0xfd4 is untouched.

    Returns a dict with path ("stamp" or "max"), the final slot,
    the stamped groups, and whether obj+0xfd4 was written.
    The native %rax on return (log callee return on the stamp
    path, previous slot value on the max path) is not a pinned
    part of this contract.
    """
    count = _s32(count)
    if count < 0:
        raise ValueError("negative group count")
    groups = _groups(groups, "groups")
    if len(groups) < count:
        raise ValueError("fewer groups than count")
    # Only groups[0:count] are read by the predicate, the maximum and
    # the caller; groups beyond the count are carried through untouched
    # instead of being masked (or crashing on a non-integer stamp the
    # routine never reads).
    # Only the first count groups are read, so only they are
    # shape-checked; groups beyond the count stay carried through
    # untouched below, exactly as before.
    stamps = ([[_u64(s) for s in _groups(group, "group")]
               for group in groups[:count]]
              # Beyond-count groups are carried through untouched,
              # but list() shared their inner lists with the
              # caller: mutating the returned groups rewrote the
              # caller's input past the count. Copy exact lists;
              # tuples/other carried values stay as supplied.
              + [list(group) if type(group) is list else group
                 for group in groups[count:]])
    slot = 1  # entry xchg writes 1 to the slot
    if _exact(flag_byte, "flag byte") & 0xFF:
        slot = _u64(slot + 1)  # lock xadd before the first log call
    if has_zero_stamp(stamps, count):
        for gi in range(count - 1, 0, -1):
            if stamps[gi]:
                value = slot
                slot = _u64(slot + 1)
                stamps[gi] = [value] * len(stamps[gi])
        if count >= 1:
            group0 = stamps[0]
            for ei in range(len(group0) - 1, -1, -1):
                value = slot
                slot = _u64(slot + 1)
                group0[ei] = value
        return {"path": "stamp", "slot": slot, "groups": stamps,
                "fd4_written": True}
    computed = _u64(max_stamp(stamps, count) + 1)
    if computed < slot:
        computed = slot
    return {"path": "max", "slot": computed, "groups": stamps,
            "fd4_written": False}
