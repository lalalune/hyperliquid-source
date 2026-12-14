"""Python model of the RE-001 lazy-cache adapter 0x5d548a0 (node #115).

Models only the established semantics from
research/work-items/RE-001-lazy-cache-adapter-548a0-115/:
the adapter forwards its holder's +0x320 cache slot and +0x540 value
(via the getter 0x5d54890) to the cache routine 0x61bcde0 and returns
its first argument unchanged. The cache routine, under a lock pair
(0x606ca40 acquire / 0x60d52f0 release, call-shape only), either
reports the cached state (slot +0x60 non-null: out+0 dword 11, out+4
word 0, out+8 qword 0) or, on the fresh path, copies a 25-byte key
from X into the slot, builds a 0x30-byte record with 0x61bc290
(G, X[0..31], [Y], zeroing [Y]), installs it at slot +0x60, sets the
present byte at slot +0x68, and calls the notifier 0x61bca30
(call-shape only: the model records the call but does not claim what
the notifier writes into out). Builder failure frees the unpublished
allocation at 0x61bcda6. Notifier failure jumps straight to 0x61bcdb5
and keeps the published record. Both paths release and resume.
"""

RECORD_SIZE = 0x30
KEY_SIZE = 25


def _bytes_like(value, name):
    # A raw byte buffer: list spellings refuse, multi-byte-format
    # memoryviews are measured in underlying bytes, not elements.
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("%s must be an exact byte buffer" % name)
    return bytes(value)


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFFFFFFFFFFFFFFFF


class Out:
    """The out record; writes are tracked per offset."""

    def __init__(self, name):
        self.name = name
        self.writes = {}

    def write_dword(self, offset, value):
        self.writes[offset] = ("dword", value)

    def write_word(self, offset, value):
        self.writes[offset] = ("word", value)

    def write_qword(self, offset, value):
        self.writes[offset] = ("qword", value)


class Record:
    """One 0x30-byte record built by 0x61bc290."""

    def __init__(self, g, blob, moved):
        self.g = g
        self.blob = bytes(blob)
        self.moved = moved


class CacheSlot:
    """The cache slot object S at holder+0x320."""

    def __init__(self):
        self.key = bytearray(KEY_SIZE)
        self.record = None
        self.present = 0


class Holder:
    """The holder H: +0x320 cache slot, +0x540 getter value."""

    def __init__(self, g540):
        self.cache = CacheSlot()
        self.g540 = g540


def getter(holder):
    """The getter 0x5d54890: return [H+0x540]."""
    if holder is None:
        raise ValueError("null holder")
    if type(holder) is not Holder:
        raise ValueError("holder must be an exact Holder")
    return holder.g540


def build_record(g, x, y, events):
    """The builder 0x61bc290: new+0 = G, new+8..0x27 = X[0..31],
    new+0x28 = [Y], then [Y] = 0. y is a one-element list modelling
    the qword at Y, so the zeroing is observable."""
    x = _bytes_like(x, "X")
    if len(x) < 32:
        raise ValueError("X shorter than 32 bytes")
    if type(y) is not list or type(events) is not list:
        raise ValueError("Y and events must be exact lists")
    if len(y) != 1:
        raise ValueError("Y must hold exactly one qword")
    moved = _qword(y[0], "[Y]")
    record = Record(g, x[:32], moved)
    y[0] = 0
    events.append(("build_record", record))
    return record


def cache_ensure(out, slot, g, x, y, notifier, events, *, allocate=None):
    """The cache routine 0x61bcde0. notifier is a callable
    (out, record) standing in for 0x61bca30; the model records its
    call but claims nothing about what it writes into out. The optional
    allocate(size) hook models success or a throw at 0x61bce89. The
    builder supplies the record object on success."""
    if slot is None or out is None:
        raise ValueError("null slot or out")
    if type(out) is not Out or type(out.writes) is not dict:
        raise ValueError("out must be an exact Out")
    if not isinstance(slot, CacheSlot):
        raise ValueError("slot must be a CacheSlot")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    slot_fields = slot.__dict__
    if not {"key", "record", "present"} <= set(slot_fields):
        raise ValueError("slot is missing its stored fields")
    events.append(("acquire",))
    if slot_fields["record"] is not None:
        out.write_dword(0x00, 11)
        out.write_word(0x04, 0)
        out.write_qword(0x08, 0)
        events.append(("release",))
        return out
    # Fresh path only: the cached arm above never reads X or Y.
    # Validate both before the key copy or allocation so a refused
    # spelling leaves the slot untouched.
    if notifier is not None and not callable(notifier):
        raise ValueError("notifier must be callable")
    if allocate is not None and not callable(allocate):
        raise ValueError("allocate must be callable")
    if type(slot_fields["key"]) is not bytearray or len(
            slot_fields["key"]) != KEY_SIZE:
        raise ValueError("slot key must be an exact 25-byte bytearray")
    if type(slot_fields["present"]) is not int:
        raise ValueError("slot present must be an exact integer")
    x = _bytes_like(x, "X")
    if len(x) < KEY_SIZE:
        raise ValueError("X shorter than the 25-byte key")
    if type(y) is not list:
        raise ValueError("Y must be an exact list")
    if len(y) != 1:
        raise ValueError("Y must hold exactly one qword")
    _qword(y[0], "[Y]")
    slot_fields["key"][0:16] = x[0:16]
    slot_fields["key"][9:25] = x[9:25]
    events.append(("alloc", RECORD_SIZE))
    if allocate is not None:
        try:
            allocate(RECORD_SIZE)
        except Exception:
            # No pointer has been saved to the stack at this call.
            cleanup(None, events)
            raise
    try:
        record = build_record(g, x, y, events)
    except Exception:
        # The allocation belongs to this frame until publication.
        _unwind(True, events)
        raise
    slot.record = record
    slot.present = 1
    published = slot.__dict__["record"]
    events.append(("notifier", published))
    if notifier is not None:
        try:
            notifier(out, published)
        except Exception:
            # 0x61bcebd -> 0x61bcecc -> 0x61bcdb5 skips delete.
            cleanup(None, events)
            raise
    events.append(("release",))
    return out


def cleanup(record, events):
    """The cleanup routine 0x61bcda6. An owned, unpublished
    allocation is freed first. Pass None for release only. Either way unwinding
    resumes afterwards."""
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    _unwind(record is not None, events)


def _unwind(owns_allocation, events):
    if owns_allocation:
        events.append(("free_record", RECORD_SIZE))
    events.append(("release",))
    events.append(("resume",))


def adapter(out, holder, x, y, notifier, events, *, allocate=None):
    """The adapter 0x5d548a0: forward holder fields to the cache
    routine and return out unchanged."""
    if holder is None:
        raise ValueError("null holder")
    if type(holder) is not Holder:
        raise ValueError("holder must be an exact Holder")
    slot = holder.cache
    g = getter(holder)
    cache_ensure(out, slot, g, x, y, notifier, events, allocate=allocate)
    return out
