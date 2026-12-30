"""Python model of node #115's guard value-exchange chain: the
acquire wrapper 0x607c700, the release wrapper 0x607c720, the
exchange core 0x607c3b0, the exchange 0x6078810 and the gated
TLS-object getter 0x6078650.

Implements the semantics pinned by
research/work-items/RE-001-guard-exchange-c700-115. The chain is
closed: none of the five windows calls anything outside the chain,
and there are no PLT calls.

State shapes (all plain dicts, no binary layout):

- A thread state is ``{"gate": value, "object": object_or_None}``:
  ``gate`` mirrors the qword at thread-pointer - 0x30 (only its
  zero-ness is ever tested; the value is passed on to the exchange,
  which never dereferences it), ``object`` mirrors the qword at
  thread-pointer - 0x38.
- An object is ``{"flag": int, "field30": int}``: ``flag`` is the
  byte at object + 0x00, ``field30`` the 32-bit dword at
  object + 0x30 that the exchange swaps.
- A guard slot is ``{"value": int}``, mirroring the 4-byte stack
  slot each caller passes to the two wrappers.

Native-width reads: the binary performs no range checks, so raw
values are read at the width of their field -- the flag byte
modulo 256, the exchanged/field30/slot dwords modulo 2**32, and
the gate qword modulo 2**64 (only its zero-ness is tested).
"""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an integer" % name)
    return value


def _pinned_masks():
    # MASK32/MASK64 are the dword/qword widths: rebound or
    # deleted masks exchanged the slot at a foreign width and
    # tested the gate at a foreign width (or crashed raw).
    if globals().get("MASK32") != (1 << 32) - 1 or \
            globals().get("MASK64") != (1 << 64) - 1:
        raise ValueError("mask constants are not the pinned widths")


def _u32(value, name="value"):
    _pinned_masks()
    return _exact(value, name) & MASK32


def _flag(value):
    return _exact(value, "flag") & 0xFF


def _is_null_pointer(value):
    """A pointer qword is null as None, 0, or 2**64 wrapping to 0;
    opaque non-integer tokens stay live."""
    _pinned_masks()
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _exact_dict(value, name, allowed):
    # Exact dict only: a subclass lying through __getitem__
    # could spell the gate/object/flag/field30 a record does
    # not hold, and one lying through __setitem__ could
    # swallow the field30/slot stores the exchange reports.
    # The key set is the documented shape too: a foreign key
    # (or a str-subclass spelling of a field) hides beside
    # the record the chain walks. Only the key set is
    # pinned; fields on unread arms stay unread.
    if type(value) is not dict or any(
            type(key) is not str for key in value) or not (
            set(value) <= allowed):
        raise ValueError("%s must be an exact dict" % name)
    return value


def _field(record, name, owner):
    # A field the taken arm actually reads must be present: a
    # missing one is a malformed record refusing with ValueError
    # like every other shape refusal here, not a raw KeyError.
    # Fields on unread arms are never fetched through here, so
    # they stay unread (a closed gate never reads the object,
    # a closed flag never reads field30).
    if name not in record:
        raise ValueError("%s is missing field %r" % (owner, name))
    return record[name]


def gated_object(state):
    """Gated TLS-object getter 0x6078650.

    Returns the object at thread-pointer - 0x38, or None when the
    slot is 0 or the object's flag byte at + 0x00 is 0. Reads and
    writes nothing else.
    """
    _exact_dict(state, "state", {"gate", "object"})
    obj = _field(state, "object", "state")
    if _is_null_pointer(obj):
        return None
    _exact_dict(obj, "object", {"flag", "field30"})
    if _flag(_field(obj, "flag", "object")) == 0:
        return None
    return obj


def exchange(state, value):
    """Exchange 0x6078810.

    Asks the gated getter for the object; when there is none,
    returns 0 and writes nothing. Otherwise atomically swaps
    ``value`` with the dword at object + 0x30 (the binary uses
    ``xchg``, which is always locked against a memory operand) and
    returns the previous dword. The first argument the core passes
    (the gate qword) is accepted here only through ``state`` and is
    never dereferenced, exactly as in the binary.
    """
    obj = gated_object(state)
    if obj is None:
        # No object: the value dword is never read.
        return 0
    value = _u32(value)
    old = _u32(_field(obj, "field30", "object"), "field30")
    obj["field30"] = value
    return old


def guard_exchange(state, value):
    """Exchange core 0x607c3b0.

    When the qword at thread-pointer - 0x30 is 0, returns 0 and
    touches nothing. Otherwise tail-jumps to the exchange with the
    same value; the gate qword is forwarded as the exchange's first
    argument, which the exchange never dereferences.
    """
    _exact_dict(state, "state", {"gate", "object"})
    _pinned_masks()
    if not (_exact(_field(state, "gate", "state"), "gate") & MASK64):
        # Gate closed: the value dword is never read.
        return 0
    return exchange(state, value)


def acquire(state, slot, value):
    """Acquire wrapper 0x607c700.

    Stores the result of ``guard_exchange(state, value)`` -- the
    dword displaced from the object's + 0x30 field, or 0 when a
    gate is closed -- into the caller's 4-byte slot. Callers pass
    small constants (9 in the element-prepare caller mapped by
    RE-001-element-prepare-115, 5 at call site 0x5e00207).
    """
    # Refuse a lying slot before the exchange side effect.
    _exact_dict(slot, "slot", {"value"})
    slot["value"] = guard_exchange(state, value)


def release(state, slot):
    """Release wrapper 0x607c720.

    Returns ``guard_exchange(state, slot["value"])``: it exchanges
    the value saved in the slot back into the object's + 0x30 field
    and yields the dword displaced by that exchange. At all 22
    binary call sites the returned dword is not consumed (the
    instruction after each call reloads the caller's stack canary
    or continues with unrelated state).
    """
    _exact_dict(slot, "slot", {"value"})
    # The slot dword is unread when the gate qword is closed
    # (a malformed value there already returns 0), so do not
    # fetch it before the gate test: a missing value on that
    # arm stays unread instead of crashing, and on the open
    # arm a missing value refuses with ValueError.
    _exact_dict(state, "state", {"gate", "object"})
    if not (_exact(_field(state, "gate", "state"), "gate") & MASK64):
        return 0
    return guard_exchange(state, _field(slot, "value", "slot"))
