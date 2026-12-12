"""Python model of node #115 routine 0x5d52bb0 (RE-001 last-slot scan).

The routine takes a holder, a container and a count and returns an
int. The model takes the table entries directly (a collection of
(low, high) qword pairs, indexed by table index) plus the two
fallback callables, because the binary's fallback callees
(0x5f6c740 and 0x5f6c300) are pinned by call shape only.

Entry call 0x60d5390(H+0x700) is recorded as an event; its result
is ignored by the binary, so the model ignores it too.
"""

ENTRY_CALL = 0x60D5390
FIRST_CALLEE = 0x5F6C740
SECOND_CALLEE = 0x5F6C300
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _signed64(value):
    value &= MASK64
    return value - (1 << 64) if value >= (1 << 63) else value


def _signed32(value):
    value &= MASK32
    return value - (1 << 32) if value >= (1 << 31) else value


def _exact_int(value, label):
    # Count is a dword in ecx, entry bounds and fallback results are
    # qwords: bool/non-integer inputs must not alias a native operand
    # (True reading as 1) or crash with TypeError. Genuine integers
    # keep the existing native-width masking below.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (label, value))
    return value


def last_slot_scan(count, entries, first, second):
    """Run the scan. Returns (result, events).

    count: low 32 bits of ecx, returned as a signed int on early exit.
    entries: indexable (low, high) qword pairs. The first index is the
        signed 32-bit result of count minus one. The scan reads only
        positive indices, stopping at the first winning entry.
    first(index): stands for 0x5f6c740(element, index).
    second(count): stands for 0x5f6c300(element, count).
    events: ("entry_call", address) then, per fallback round,
        ("first", index, result) and ("second", count, result).
    """
    count = _signed32(_exact_int(count, "count"))
    events = [("entry_call", ENTRY_CALL)]
    # 0x5d52bc2 computes the difference in r14d before the signed guard.
    idx = _signed32(count - 1)
    if idx <= 0:
        return count, events
    while True:
        low, high = entries[idx]
        _exact_int(low, "entry low")
        _exact_int(high, "entry high")
        span = _signed64(high - low) >> 3
        # 0x5d52c43 tests eax after the signed 64-bit shift at 0x5d52c3f.
        if _signed32(span) > 0:
            return _signed32(idx + 1), events
        # Both fallback calls happen before either result is read, as
        # in the binary; validation must not suppress the second call.
        a_raw = first(idx)
        b_raw = second(count)
        a = _exact_int(a_raw, "first fallback result") & MASK64
        b = _exact_int(b_raw, "second fallback result") & MASK64
        events.append(("first", idx, a))
        events.append(("second", count, b))
        if a < b:
            return _signed32(idx + 1), events
        idx -= 1
        if idx == 0:
            return 1, events
