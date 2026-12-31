"""Python model of the node #115 twin inner queries pinned by
RE-001-twin-inner-queries-21f0-2760-115.

Routines (node #115, work/hl-node-115.bin):
  * twin inner query, tag 5  0x61b21f0..0x61b2738
  * twin inner query, tag 6  0x61b2760..0x61b2ca8
  * throttle gate           0x61b1930..0x61b19e7
  * limit check             0x61b1910..0x61b192b
  * flag-bit setter         0x61b18b0..0x61b18c8
  * frame-and-deliver       0x61b1a10..0x61b1ac6
  * ULEB128 encoder         0x61bd410..0x61bd4e9
  * frame builder           0x61b1260..0x61b13a3

The twins are one routine compiled twice: the tag byte (0x5 or
0x6) is the only semantic difference. The gate decides whether a
message is built; the chain walk picks a handler; the message is
mask || LE32(u32) || length-prefixed pairs; the frame is the
handler return || tag || LE32(message length) || message, delivered
by the target's virtual slot +0x10. Virtual targets (slot +0x20,
slot +0x10, the handler slot +0x98) are injected as callables so
the behavior is testable without the target's vtables.
"""

import struct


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



WALKER = 0x5D4D490
TAG_MASK = {3: 0x02, 4: 0x01, 5: 0x04, 6: 0x08, 13: 0x10}
MAX_STRING = 0x3FFFFFFFFFFFFFFF
LENGTH_ERROR = "basic_string::append"


def _exact(value, name, mask):
    # A native field read exactly: bool/float spellings never alias
    # (a float tag 5.0 previously matched TAG_MASK[5] by equality).
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes_like(value, name):
    # Exact buffer shapes only: a bytes/bytearray subclass can
    # spell different content through __bytes__ than the buffer
    # it holds, so the message/frame would carry bytes the
    # caller never supplied. A memoryview is still measured in
    # its underlying bytes.
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("%s must be a byte buffer" % name)
    # A strided memoryview compacts under bytes() (every
    # other byte) and a multi-dimensional one flattens, so
    # the message/frame would carry bytes at offsets the
    # binary never reads; only a contiguous 1-D view spells
    # the buffer (measured in its underlying bytes).
    if type(value) is memoryview and (value.ndim != 1
                                      or not value.c_contiguous):
        raise ValueError("%s must be a byte buffer" % name)
    return bytes(value)


class LengthError(Exception):
    """Raised where the binary throws __throw_length_error."""


def uleb128(value):
    """The 0x61bd410 encoder: 1 byte to 0x7f, 2 to 0x3fff,
    3 to 0x1fffff, 4 to 0xfffffff, 5 above."""
    # 0x61bd417 compares ESI with 0x7f and 0x61bd439 shifts ECX.
    value = _exact(value, "uleb128 value", 0xFFFFFFFF)
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def set_bit(mask, bit):
    """The 0x61b18b0 flag-bit setter: returns (new mask, changed),
    where changed is 1 exactly when the bit was clear before."""
    mask = _exact(mask, "flag mask", 0xFFFFFFFFFFFFFFFF)
    if type(bit) is not int:
        raise ValueError("flag bit must be an exact integer")
    # 0x61b18ba: bts %rsi, %rdx selects bit index modulo 64.
    new = mask | (1 << (bit & 63))
    return new, 1 if new != mask else 0


def check_append_room(size, needed):
    """The length guard every append in the twins and the frame
    builder applies: remaining capacity must exceed the needed
    length, else __throw_length_error("basic_string::append")."""
    size = _exact(size, "size", 0xFFFFFFFFFFFFFFFF)
    needed = _exact(needed, "needed", 0xFFFFFFFFFFFFFFFF)
    if MAX_STRING - size <= needed:
        raise LengthError(LENGTH_ERROR)


class Obj:
    """The obj the twins take in rsi: chain head at +0x00, limit
    at +0x08, throttle limit at +0x10, flag bits at +0x18,
    delivery target at +0x28, throttle counter at +0x30. The
    target's slot +0x20 is injected as `slot20`."""

    def __init__(self, chain_head, limit8, limit10, flags18,
                 target, slot20):
        self.chain_head = chain_head
        self.limit8 = limit8
        self.limit10 = limit10
        self.flags18 = flags18
        self.target = target
        self.counter30 = 0
        self.slot20 = slot20


def limit_check(obj):
    """The 0x61b1910 limit check: 1 exactly when the limit at
    obj+0x08 is below the target slot +0x20 return (unsigned)."""
    # Exact Obj only: a subclass can spell the limit/flags/
    # counter fields through properties and swallow the gate's
    # counter store at obj+0x30.
    if type(obj) is not Obj:
        raise ValueError("obj must be an exact Obj")
    limit = _exact(obj.limit8, "limit at +0x08", 0xFFFFFFFFFFFFFFFF)
    if not callable(obj.slot20):
        raise ValueError("slot +0x20 must be callable")
    returned = _exact(obj.slot20(), "slot +0x20 return",
                      0xFFFFFFFFFFFFFFFF)
    return 1 if limit < returned else 0


def gate(obj, tag):
    """The 0x61b1930 throttle gate. Returns True exactly when the
    message must be built, False when the query must be skipped
    (and the out record zeroed). The gate mutates the throttle
    counter at obj+0x30 on the counter path."""
    tag = _exact(tag, "tag", 0xFF)
    if limit_check(obj):
        return False
    mask = _get_strict(TAG_MASK, tag)
    if mask is not None and _exact(
            obj.flags18, "flags at +0x18", 0xFFFFFFFFFFFFFFFF) & mask:
        return False
    # Validate the throttle fields before the counter store so a
    # refused spelling leaves obj+0x30 untouched.
    limit10 = _exact(obj.limit10, "limit at +0x10", 0xFFFFFFFFFFFFFFFF)
    counter = (_exact(obj.counter30, "counter at +0x30",
                      0xFFFFFFFFFFFFFFFF) + 1) & 0xFFFFFFFFFFFFFFFF
    obj.counter30 = counter
    if counter < limit10:
        return False
    obj.counter30 = 0
    return True


def pick_handler(links):
    """The chain walk: links are the vtable slot +0x98 values of
    the twelve links reachable via +0x20 from *(obj). Returns the
    index of the first link whose slot differs from the walker,
    or 11 when all eleven comparisons pass (the twelfth link's
    slot is then called unconditionally)."""
    # Exact list/tuple only: a dict spells the chain by integer
    # key and a list subclass can spell each slot through
    # __getitem__, picking a handler the chain never held.
    if type(links) not in (list, tuple):
        raise ValueError("links must be an exact list/tuple")
    if len(links) < 12:
        raise ValueError("the walk needs twelve reachable links")
    for i in range(11):
        if _exact(links[i], "chain slot", 0xFFFFFFFFFFFFFFFF) != WALKER:
            return i
    return 11


def build_message(u32, pair_a, pair_b=None, pair_c=None):
    """The twins' message: mask8 || LE32(u32) || ULEB128(lenA) ||
    A || [ULEB128(lenB) || B] || [ULEB128(lenC) || C]. Each pair
    is (data bytes, length); a pair is present exactly when its
    length is nonzero. The mask has bits 4 and 5 always set, bit
    6 exactly when pair B is present, bit 7 exactly when pair C
    is present."""
    u32 = _exact(u32, "u32", 0xFFFFFFFF)
    # Validate every present pair before building: a pair's length
    # is a qword (bool/float spellings refuse, negative lengths
    # refuse as before) and its data a raw byte buffer. An absent
    # pair's data stays unread.
    pairs = []
    for pair in (pair_a, pair_b, pair_c):
        if pair is None:
            pairs.append(None)
            continue
        # A pair is an exact (data, length) tuple/list: unpacking
        # alone reads a dict as its two keys, spelling a pair
        # the caller never supplied.
        if type(pair) not in (tuple, list) or len(pair) != 2:
            raise ValueError("pair must be an exact (data, length) pair")
        data, length = pair
        if type(length) is not int:
            raise ValueError("pair length must be an exact integer")
        if length < 0:
            raise ValueError("pair length must not be negative")
        if length == 0:
            pairs.append(None)
            continue
        data = _bytes_like(data, "pair data")
        if length > len(data):
            raise ValueError("pair length exceeds supplied data")
        pairs.append((data, length))
    pair_a, pair_b, pair_c = pairs
    mask = 0
    mask, _ = set_bit(mask, 4)
    mask, _ = set_bit(mask, 5)
    if pair_b is not None and pair_b[1] != 0:
        mask, _ = set_bit(mask, 6)
    if pair_c is not None and pair_c[1] != 0:
        mask, _ = set_bit(mask, 7)
    out = bytearray()
    check_append_room(len(out), 8)
    out += struct.pack("<Q", mask)
    check_append_room(len(out), 4)
    out += struct.pack("<I", u32 & 0xFFFFFFFF)
    for pair in (pair_a, pair_b, pair_c):
        if pair is None:
            continue
        data, length = pair
        encoded = uleb128(length)
        check_append_room(len(out), len(encoded))
        out += encoded
        check_append_room(len(out), length)
        out += data[:length]
    return bytes(out)


def frame(handler_return, tag, message):
    """The 0x61b1260 frame builder: raw8(return) || byte(tag) ||
    LE32(len(message)) || message."""
    handler_return = _exact(handler_return, "handler return",
                            0xFFFFFFFFFFFFFFFF)
    tag = _exact(tag, "tag", 0xFF)
    message = _bytes_like(message, "message")
    out = bytearray()
    check_append_room(len(out), 8)
    out += struct.pack("<Q", handler_return)
    check_append_room(len(out), 1)
    out.append(tag)
    check_append_room(len(out), 4)
    out += struct.pack("<I", len(message))
    check_append_room(len(out), len(message))
    out += message
    return bytes(out)


def zero_out_record():
    """The out record the twins write on the gate-true path:
    u32 0 at +0x00, u16 0 at +0x04, qword 0 at +0x08."""
    return {"u32": 0, "u16": 0, "qword": 0}


def caller_out_copy(twin_out):
    """What the callers (0x5d55451 / 0x5d555b1) copy from the
    twin's out record into their own out: the u32 at +0x00 and
    the u16 at +0x04."""
    # Exact dict only: a subclass can spell the u32/u16 fields
    # through __getitem__ instead of holding them. A
    # str-subclass key hash/eq-matches "u32"/"u16" too, so each
    # field is read only from an exact str key; a missing or
    # respelled field keeps its KeyError, and the qword field
    # the callers never copy stays unread.
    if type(twin_out) is not dict:
        raise ValueError("twin_out must be an exact dict")
    for name in ("u32", "u16"):
        if not any(type(key) is str and key == name
                   for key in twin_out):
            raise KeyError(name)
    return (_exact(twin_out["u32"], "out u32", 0xFFFFFFFF),
            _exact(twin_out["u16"], "out u16", 0xFFFF))


def twin_query(obj, tag, u32, pair_a, pair_b=None, pair_c=None,
               handler=None, deliver=None):
    """One twin inner query end to end. `handler(link_index)`
    stands in for the chain-walk slot call and returns the
    handler's qword; `deliver(out, target, frame_bytes)` stands
    in for the target's virtual slot +0x10 and fills the out
    record. Returns (out record dict, frame bytes or None)."""
    out = zero_out_record()
    # Snapshot the throttle counter before the gate consumes it:
    # a query refused on the proceed path (non-callable handler,
    # malformed pair, bad handler return) used to leave the
    # counter reset, so the retry was throttled as if the refused
    # query had been delivered. The gate-skip arm still leaves
    # handler/deliver/pairs unread.
    missing = object()
    state = (object.__getattribute__(obj, "__dict__")
             if type(obj) is Obj else None)
    counter_before = (state.get("counter30", missing)
                      if type(state) is dict else missing)
    if not gate(obj, tag):
        return out, None
    try:
        # Handler/deliver are the chain slot and delivery slot,
        # read only on the proceed path: refuse a non-callable
        # before either runs.
        if not callable(handler) or not callable(deliver):
            raise ValueError("handler and deliver must be callable")
        index = pick_handler(obj.chain_head)
        # Build (and thereby validate) the message before the
        # handler slot runs, so a malformed pair cannot strand
        # the handler's side effects without a delivery.
        message = build_message(u32, pair_a, pair_b, pair_c)
        value = handler(index)
        framed = frame(value, tag, message)
    except (ValueError, LengthError):
        if counter_before is not missing:
            obj.counter30 = counter_before
        raise
    deliver(out, obj.target, framed)
    return out, framed
