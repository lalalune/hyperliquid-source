"""Python model of node #115 routine 0x5d52bb0 (RE-001 last-slot scan).

The routine takes a holder, a container and a count and returns an
int. The model takes the table entries directly (a collection of
(low, high) qword pairs, indexed by table index) plus the two
fallback callables, because the binary's fallback callees
(0x5f6c740 and 0x5f6c300) are pinned by call shape only.

Entry call 0x60d5390(H+0x700) is recorded as an event; its result
is ignored by the binary, so the model ignores it too.
"""
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



ENTRY_CALL = 0x60D5390
FIRST_CALLEE = 0x5F6C740
SECOND_CALLEE = 0x5F6C300
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

def _pinned(name, expected):
    # MASK32/MASK64 are the native dword/qword widths and
    # ENTRY_CALL the recorded entry callee: rebound, counts and
    # spans read at the wrong width and the event log names a
    # callee the binary never calls; deleted, they crashed raw.
    # Checked only where each is read.
    if type(_get_strict(globals(), name)) is not int or \
            _get_strict(globals(), name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)



def _signed64(value):
    _pinned("MASK64", (1 << 64) - 1)
    value &= MASK64
    return value - (1 << 64) if value >= (1 << 63) else value


def _signed32(value):
    _pinned("MASK32", (1 << 32) - 1)
    value &= MASK32
    return value - (1 << 32) if value >= (1 << 31) else value


def _exact_int(value, label):
    # Count is a dword in ecx, entry bounds and fallback results are
    # qwords: bool/non-integer inputs must not alias a native operand
    # (True reading as 1) or crash with TypeError. Genuine integers
    # keep the existing native-width masking below.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % label)
    return value


def _exact_entries(entries):
    # Entries are the table itself: an exact list/tuple indexed by
    # table index, or an exact dict for a sparse table (the tests pin
    # both). A subclass or other indexable could run __getitem__ side
    # effects or answer differently on each read, so it must not alias
    # the plain table.
    if type(entries) not in (list, tuple, dict):
        raise ValueError("entries is not an exact list/tuple/dict")
    return entries


def _exact_pair(entry):
    # An entry is a (low, high) qword pair. Unpacking alone is
    # shape-blind: a two-byte bytes/bytearray entry would be read as
    # its byte values, a two-key dict as its keys, and a list would
    # alias the tuple -- all silently producing a span.
    if type(entry) is not tuple or len(entry) != 2:
        raise ValueError("entry is not an exact (low, high) tuple")
    return entry


def _exact_fallbacks(first, second):
    # Both fallbacks are called before either result is read, so a
    # non-callable second fallback must be refused before the first
    # call's side effects happen, not after them.
    for label, fallback in (("first", first), ("second", second)):
        if not callable(fallback):
            raise ValueError("%s fallback is not callable" % label)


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
    _pinned("ENTRY_CALL", 0x60D5390)
    events = [("entry_call", ENTRY_CALL)]
    # 0x5d52bc2 computes the difference in r14d before the signed guard.
    idx = _signed32(count - 1)
    if idx <= 0:
        return count, events
    entries = _exact_entries(entries)
    while True:
        # A sparse dict keyed by True/1.0 hash-equals index 1
        # without being it, and a missing index crashes with a
        # raw KeyError/IndexError: the read index must be an
        # exact integer key (dict) or in range (list/tuple).
        # Only the index actually read is checked, so unread
        # keys stay unread.
        if type(entries) is dict:
            if not any(type(key) is int and key == idx
                       for key in entries):
                raise ValueError(
                    "entries has no exact integer index %d" % idx)
        elif idx >= len(entries):
            raise ValueError("entries index out of range: %d" % idx)
        low, high = _exact_pair(entries[idx])
        _exact_int(low, "entry low")
        _exact_int(high, "entry high")
        diff = _signed64(high - low)
        # (low, high) bounds a range of 8-byte elements, so only
        # a whole multiple of 8 spells an element count. The
        # arithmetic shift below would floor any other span onto
        # an honest count (12 aliases 8, 4 aliases the empty
        # range, -10 aliases -16); refuse it instead. Zero and
        # negative whole multiples keep the fallback arm below,
        # and only the entry actually read is checked.
        if diff % 8 != 0:
            raise ValueError(
                "entry span is not a whole number of 8-byte elements")
        span = diff >> 3
        # 0x5d52c43 tests eax after the signed 64-bit shift at 0x5d52c3f.
        if _signed32(span) > 0:
            return _signed32(idx + 1), events
        # Both fallback calls happen before either result is read, as
        # in the binary; validation must not suppress the second call.
        # Callable shape is checked first so a non-callable second
        # fallback cannot strand the first call's side effects.
        _exact_fallbacks(first, second)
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
