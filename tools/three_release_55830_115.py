"""Python model of the node #115 three-release routine at 0x5d55830
(RE-001 work item) and its shared release helper pair.

The routine takes one object pointer in rdi and releases, in order,
the refcounted pointers at object +0x28, +0x18 and +0x08. A null
pointer is skipped; a non-null pointer is passed to the shared
release helper 0x5d350c0. The first two releases are direct calls;
the third is a tail jump, so the helper's return is the routine's
return when the +0x08 pointer is non-null. The routine writes
nothing back to the object: the three fields keep their pointers.

The helper pair works on a packed 64-bit count at target +0x08,
viewed as two 32-bit halves (low at +0x08, high at +0x0c):

  * low half (0x5d350c0): if the whole qword equals 0x100000001,
    the count is zeroed, vtable slot 0x10 is called, and control
    tail-jumps to vtable slot 0x18. Otherwise the low half is
    decremented -- with a plain store when the guard byte at
    0x64ed290 is nonzero, with a locked xadd when it is zero --
    and if the old low half was 1 (the low half reached zero),
    control passes to the high-half fragment.
  * high half (0x5d35070, its own FDE): vtable slot 0x10 is called,
    the high half is decremented (plain or locked by the same
    guard byte), and if the old high half was 1, control
    tail-jumps to vtable slot 0x18; otherwise it returns.

So slot 0x10 (the destructor body) runs when the low half reaches
zero, and slot 0x18 (the deleting destructor) runs only when the
high half also reaches zero -- or immediately on the packed
0x100000001 sentinel, where both halves are 1.

A refcounted target is a ``RefCounted`` with ``low`` and ``high``
halves and a ``name`` used only to label events. An event is
``("destructor", name)`` for a slot-0x10 call or ``("deleter",
name)`` for a slot-0x18 tail jump. The plain and locked decrement
paths produce identical observable events.
"""

FIELDS = ("+0x28", "+0x18", "+0x08")

SENTINEL = 0x100000001
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # 0x5d5583c / 0x5d5584a / 0x5d55858: test %rdi,%rdi; je skips null qwords.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _dword(name, value):
    """Read one 32-bit count half at native dword width.

    Base-type masking bypasses a subclass's __and__ while retaining
    its stored integer value; bool and non-integers remain invalid.
    """
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s is not a dword: %r" % (name, value))
    return int.__and__(value, MASK32)

def _field(obj, name):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    # Only an exact str key in the instance dict is the stored
    # field: subscript also found a str-subclass key
    # hash-equal to name/low/high, so the event label and
    # both count halves driving the destructor/deleter
    # events were read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r" % (type(obj).__name__, name))


class RefCounted:
    """One refcounted target: two 32-bit count halves."""

    def __init__(self, name, low, high):
        self.name = name
        self.low = low
        self.high = high


def release(ref, events):
    """Apply the helper pair to one refcounted target."""
    # Exact RefCounted/events only: a subclass can spell the
    # count halves or name through properties and swallow the
    # decrement stores, and a list subclass can swallow the
    # destructor/deleter events the release reports.
    if type(ref) is not RefCounted or type(_field(ref, "name")) is not str:
        raise ValueError("ref must be an exact RefCounted")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    name = _field(ref, "name")
    low = _dword("low", _field(ref, "low"))
    high = _dword("high", _field(ref, "high"))
    if low == 0 and high == 0:
        # Refuse before writing the masked halves back: a
        # refused release must leave the target untouched.
        raise ValueError(f"{name}: release of a zero-count target")
    ref.low, ref.high = low, high
    if (ref.high << 32) | ref.low == SENTINEL:
        ref.low = 0
        ref.high = 0
        events.append(("destructor", name))
        events.append(("deleter", name))
        return
    old_low = ref.low
    ref.low = (ref.low - 1) & MASK32
    if old_low == 1:
        events.append(("destructor", name))
        old_high = ref.high
        ref.high = (ref.high - 1) & MASK32
        if old_high == 1:
            events.append(("deleter", name))


def teardown(holder):
    """Simulate the routine; return the ordered destructor/deleter events.

    ``holder`` maps each field in FIELDS to a RefCounted or None.
    The holder mapping is never mutated: pointers are not cleared.
    """
    # Exact holder, and every reached ref validated before the
    # first release: a dict subclass could spell a field's
    # target, and a lying later ref must not leave earlier
    # fields already released behind the refusal.
    if type(holder) is not dict:
        raise ValueError("holder must be an exact dict")
    # Exact field set: a missing field crashed with a raw
    # KeyError mid-validation, and an extra field was silently
    # ignored, so a holder carrying a fourth pointer tore down
    # as if that pointer did not exist.
    if set(holder) != set(FIELDS) or any(
            type(key) is not str for key in holder):
        raise ValueError("holder must hold exactly the three fields")
    # Simulate the count halves per target identity: the same
    # target may legitimately sit in two fields when its count
    # covers both releases, but an aliased over-release (the
    # second release reaching an already-zeroed count) must
    # refuse here, before the first field is released behind it.
    simulated = {}
    for field in FIELDS:
        ref = holder[field]
        if not _is_null_qword(ref) and (type(ref) is not RefCounted
                                        or type(_field(ref, "name")) is not str):
            raise ValueError("holder fields must be exact RefCounted")
        if not _is_null_qword(ref):
            # Validate the count halves too, not just the shape:
            # a bool/zero-count later field otherwise refused
            # only after the earlier fields had already been
            # released (destructor/deleter events emitted and
            # counts decremented) behind the refusal.
            if id(ref) in simulated:
                low, high = simulated[id(ref)]
            else:
                low = _dword("low", _field(ref, "low"))
                high = _dword("high", _field(ref, "high"))
            if low == 0:
                # The low half is the owner count the destructor
                # fires on: an aliased second release reaching
                # low==0 (high still nonzero, e.g. low=1/high=2
                # filed in two fields) wrapped low to 0xFFFFFFFF
                # instead of refusing like the both-zero case.
                raise ValueError(
                    f"{_field(ref, 'name')}: "
                    "release of a zero-count target")
            if (high << 32) | low == SENTINEL:
                simulated[id(ref)] = (0, 0)
            else:
                old_low = low
                low = (low - 1) & MASK32
                if old_low == 1:
                    high = (high - 1) & MASK32
                simulated[id(ref)] = (low, high)
    events = []
    for field in FIELDS:
        ref = holder[field]
        if not _is_null_qword(ref):
            release(ref, events)
    return events
