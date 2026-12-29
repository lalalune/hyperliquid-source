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

from decimal import Decimal
from fractions import Fraction

RECORD_SIZE = 0x30
KEY_SIZE = 25
MASK64 = (1 << 64) - 1


def _field(obj, name):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    # Only an exact str key in the instance dict is the stored
    # field: subscript also found a str-subclass key
    # hash-equal to cache/g540/record/key/writes, so the
    # forwarded slot and value, the cached/fresh test,
    # the key copy, and the out writes were read from a
    # key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r" % (type(obj).__name__, name))


def _is_null_pointer(value):
    """A pointer qword is null as None, 0, or 2**64 wrapping to 0;
    opaque non-integer tokens stay live."""
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque token: False, 0.0 and Decimal(0)
    # hash/compare as the null qword (True/1.0 as qword 1) yet
    # read as a live cached record, so the cached arm reported
    # status 11 for a slot holding no record and never built,
    # installed or notified one. Refuse them like the sibling
    # lazy-init models, before either arm writes anything.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("record is not a pointer value")
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _bytes_like(value, name):
    # A raw byte buffer: list spellings refuse, multi-byte-format
    # memoryviews are measured in underlying bytes, not elements.
    # Exact shapes only: a bytes/bytearray subclass, or a strided /
    # multi-dimensional memoryview compacted by bytes(), would spell
    # key/record bytes other than the contiguous buffer X points at.
    if type(value) in (bytes, bytearray):
        return bytes(value)
    if type(value) is memoryview:
        if value.ndim != 1 or not value.c_contiguous:
            raise ValueError(
                "%s must be a one-dimensional contiguous buffer" % name)
        return value.tobytes()
    raise ValueError("%s must be a byte buffer" % name)


def _exact_list(value, name):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % name)
    return value


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFFFFFFFFFFFFFFFF


class Out:
    """The out record; writes are tracked per offset."""

    def __init__(self, name):
        self.name = name
        self.writes = {}

    def _write(self, kind, bits, offset, value):
        # A native store truncates to its width, like _qword masks
        # [Y]: write_dword(0, 2**32 + 11) stored the full Python
        # int, write_word(4, -1) stored -1, and bool/int-subclass
        # offsets and values aliased exact ones (True as offset 1).
        # A replaced writes container could also swallow the store
        # (dict subclass) or crash raw (list) instead of refusing
        # like every other malformed spelling in this model.
        writes = _field(self, "writes")
        if type(writes) is not dict:
            raise ValueError("out writes must be an exact dict")
        if type(offset) is not int or offset < 0:
            raise ValueError("out offset must be an exact non-negative int")
        if type(value) is not int:
            raise ValueError("%s value must be an exact integer" % kind)
        # Writes are tracked per offset, so an overlapping
        # store cannot be represented: a word at +2 after a
        # dword at +0 was recorded beside it as if both landed
        # whole, when the native store overwrites the dword's
        # high half. Refuse any overlap with a recorded write;
        # the cached arm's adjacent dword/word/qword stores
        # are unaffected.
        widths = {"dword": 4, "word": 2, "qword": 8}
        for other, (other_kind, _other_value) in writes.items():
            if offset < other + widths[other_kind] \
                    and other < offset + bits // 8:
                raise ValueError("out write overlaps a recorded write")
        writes[offset] = (kind, value & ((1 << bits) - 1))

    def write_dword(self, offset, value):
        self._write("dword", 32, offset, value)

    def write_word(self, offset, value):
        self._write("word", 16, offset, value)

    def write_qword(self, offset, value):
        self._write("qword", 64, offset, value)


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
    return _field(holder, "g540")


def build_record(g, x, y, events):
    """The builder 0x61bc290: new+0 = G, new+8..0x27 = X[0..31],
    new+0x28 = [Y], then [Y] = 0. y is a one-element list modelling
    the qword at Y, so the zeroing is observable."""
    _exact_list(events, "events")
    x = _bytes_like(x, "X")
    if len(x) < 32:
        raise ValueError("X shorter than 32 bytes")
    _exact_list(y, "Y")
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
    if type(out) is not Out:
        raise ValueError("out must be an exact Out")
    _exact_list(events, "events")
    events.append(("acquire",))
    if not _is_null_pointer(_field(slot, "record")):
        out.write_dword(0x00, 11)
        out.write_word(0x04, 0)
        out.write_qword(0x08, 0)
        events.append(("release",))
        return out
    # Fresh path only: the cached arm above never reads X or Y.
    # Validate both before the key copy or allocation so a refused
    # spelling leaves the slot untouched.
    x = _bytes_like(x, "X")
    # The builder copies X[0..31] into the record, so an X of
    # 25..31 bytes satisfies the key copy but is refused by the
    # builder -- after the key copy and allocation have already
    # mutated the slot. Refuse it here, before either, like every
    # other refused fresh-path spelling.
    if len(x) < 32:
        raise ValueError("X shorter than the 32-byte record blob")
    _exact_list(y, "Y")
    if len(y) != 1:
        raise ValueError("Y must hold exactly one qword")
    _qword(y[0], "[Y]")
    # Fresh-path callees and the key buffer are read here, before
    # the key copy: a non-callable notifier/allocate must refuse
    # with the slot untouched, not crash after publication or
    # unwind as if the callee had run; a lying key buffer could
    # swallow the copy. The cached arm above leaves all unread.
    for callee, name in ((allocate, "allocate"), (notifier, "notifier")):
        if callee is not None and not callable(callee):
            raise ValueError("%s is not callable" % name)
    key = _field(slot, "key")
    if type(key) is not bytearray or len(key) != KEY_SIZE:
        raise ValueError("slot key must be an exact 25-byte bytearray")
    key[0:16] = x[0:16]
    key[9:25] = x[9:25]
    events.append(("alloc", RECORD_SIZE))
    if allocate is not None:
        try:
            allocate(RECORD_SIZE)
        except BaseException:
            # No pointer has been saved to the stack at this
            # call. The unwind releases and resumes for every
            # exception type, not only Exception subclasses.
            _unwind(False, events)
            raise
    try:
        record = build_record(g, x, y, events)
    except BaseException:
        # The allocation belongs to this frame until
        # publication, on BaseException unwinds too: a
        # KeyboardInterrupt/SystemExit from the builder
        # skipped the free and the release/resume.
        _unwind(True, events)
        raise
    slot.record = record
    slot.present = 1
    # 0x61bceb9 reloads the published pointer after writing +0x68.
    published = _field(slot, "record")
    events.append(("notifier", published))
    if notifier is not None:
        try:
            notifier(out, published)
        except BaseException:
            # 0x61bcebd -> 0x61bcecc -> 0x61bcdb5 skips
            # delete but still releases and resumes, on
            # BaseException unwinds too.
            _unwind(False, events)
            raise
    events.append(("release",))
    return out


def cleanup(record, events):
    """The owned-record landing pad 0x61bcda6. It loads the saved
    pointer and calls sized delete without a null branch, then releases
    and resumes. Other exception paths enter at 0x61bcdb5 instead."""
    _exact_list(events, "events")
    _unwind(True, events)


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
    slot = _field(holder, "cache")
    g = getter(holder)
    cache_ensure(out, slot, g, x, y, notifier, events, allocate=allocate)
    return out
