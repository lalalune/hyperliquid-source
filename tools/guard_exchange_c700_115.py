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


def _u32(value, name="value"):
    return _exact(value, name) & MASK32


def _flag(value):
    return _exact(value, "flag") & 0xFF


def _exact_map(value, name, keys):
    # State/object/slot are plain dicts: a dict subclass can fake
    # the gate, flag, field30 or slot value through __getitem__
    # (and swallow the field30/slot store through __setitem__),
    # and a non-dict crashed with TypeError. Only the keys the
    # called arm actually reads are required, so unread arms stay
    # unread.
    if type(value) is not dict or any(key not in value for key in keys):
        raise ValueError("%s must be an exact dict with keys %r"
                         % (name, keys))
    return value


def gated_object(state):
    """Gated TLS-object getter 0x6078650.

    Returns the object at thread-pointer - 0x38, or None when the
    slot is 0 or the object's flag byte at + 0x00 is 0. Reads and
    writes nothing else.
    """
    _exact_map(state, "state", ("object",))
    obj = state["object"]
    if obj is None:
        return None
    _exact_map(obj, "object", ("flag", "field30"))
    if _flag(obj["flag"]) == 0:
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
    old = _u32(obj["field30"], "field30")
    obj["field30"] = value
    return old


def guard_exchange(state, value):
    """Exchange core 0x607c3b0.

    When the qword at thread-pointer - 0x30 is 0, returns 0 and
    touches nothing. Otherwise tail-jumps to the exchange with the
    same value; the gate qword is forwarded as the exchange's first
    argument, which the exchange never dereferences.
    """
    _exact_map(state, "state", ("gate",))
    if not (_exact(state["gate"], "gate") & MASK64):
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
    # Validate the slot before the exchange swaps field30, so a
    # malformed slot cannot leave the swap half-committed.
    _exact_map(slot, "slot", ("value",))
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
    _exact_map(slot, "slot", ("value",))
    return guard_exchange(state, slot["value"])
