"""Python model of the node #115 tag-13 inner query pinned by
RE-001-tag13-query-2cf0-115.

Routines (node #115, work/hl-node-115.bin):
  * tag-13 inner query      0x61b2cf0..0x61b3596
  * count-mismatch helper   0x61cf670..0x61cf767
  * mismatch cleanup        0x61cf650..0x61cf666
  * shared cleanup fragment 0x61b2ca8..0x61b2ce2
  * throttle gate           0x61b1930..0x61b19e7
  * limit check             0x61b1910..0x61b192b
  * flag-bit setter         0x61b18b0..0x61b18c8
  * frame-and-deliver       0x61b1a10..0x61b1ac6
  * ULEB128 encoder         0x61bd410..0x61bd4e9
  * frame builder           0x61b1260..0x61b13a3

The tag-13 query is the fifth caller of the throttle gate pinned
in the open PR #3001 and #3004 packets: same gate, same
handler-chain walk shape, same framing and delivery, but the
largest of the family (2694 bytes) and the only one with a
count-mismatch prologue and a record loop. It takes two parallel
ranges -- a range of 16-byte {data pointer, length} records and
a range of 8-byte elements -- whose counts must agree; on a
mismatch it returns an error record (code 2) holding the message
"the CFs size and keys size does not match!" instead of building.
On the build path it walks nine handler links (tenth link's slot
when all nine match), then builds mask8 (bits 8, 9, 10) ||
LE32(count) || ULEB128(len(S2)) || S2 || ULEB128(len(S3)) || S3,
where S2 concatenates one LE32 per element (each from virtual
slot +0x18 on the element) and S3 concatenates one
ULEB128(len) || data per record. Virtual targets (slot +0x20,
slot +0x10, the handler slot +0x98, each element's slot +0x18)
are injected as callables so the behavior is testable without
the target's vtables.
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
MISMATCH_MESSAGE = b"the CFs size and keys size does not match!"
MISMATCH_CODE = 2


MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _qword(value, name):
    return _exact(value, name) & MASK64


def _dword(value, name):
    return _exact(value, name) & MASK32


def _byte(value, name):
    return _exact(value, name) & 0xFF


class LengthError(Exception):
    """Raised where the binary throws __throw_length_error."""


def uleb128(value):
    """The 0x61bd410 encoder: 1 byte to 0x7f, 2 to 0x3fff,
    3 to 0x1fffff, 4 to 0xfffffff, 5 above."""
    value = _dword(value, "uleb128 value")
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
    # The mask is the obj+0x18 flag qword and the bit a native
    # bit index into it: a bool/float mask or bit, a negative
    # bit (raw shift crash) or a bit past the qword spelled a
    # flag word the setter cannot write.
    mask = _qword(mask, "flag mask")
    if type(bit) is not int or not 0 <= bit < 64:
        raise ValueError("flag bit must be an exact qword bit index")
    new = mask | (1 << bit)
    return new, 1 if new != mask else 0


def check_append_room(size, needed):
    """The length guard every append in the query and the frame
    builder applies: remaining capacity must exceed the needed
    length, else __throw_length_error("basic_string::append")."""
    # Sizes are string lengths: a bool/float or negative
    # spelling passed the guard (a negative needed length
    # always fits) instead of refusing.
    for value, name in ((size, "append size"), (needed, "append needed")):
        if type(value) is not int or value < 0:
            raise ValueError("%s must be an exact non-negative "
                             "integer" % name)
    if MAX_STRING - size <= needed:
        raise LengthError(LENGTH_ERROR)


def join_mismatch_message(first, second):
    """The 0x61cf670 count-mismatch helper: returns first, or
    first + ": " + second when the second string is non-empty.
    The tag-13 query passes an empty second string, so the
    result is the first string alone."""
    # Both are exact byte strings: truthiness let [] spell the
    # empty second string and a str/bytearray second crashed
    # raw in the concatenation.
    if type(first) is not bytes or type(second) is not bytes:
        raise ValueError("mismatch strings must be exact bytes")
    if second:
        return first + b": " + second
    return first


class Obj:
    """The obj the query takes in rsi: chain head at +0x00, limit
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
    return 1 if _qword(obj.limit8, "limit at obj+0x08") \
        < _qword(obj.slot20(), "slot +0x20 return") else 0


def gate(obj, tag):
    """The 0x61b1930 throttle gate. Returns True exactly when the
    message must be built, False when the query must be skipped
    (and the out record zeroed). The gate mutates the throttle
    counter at obj+0x30 on the counter path. Tag 13 selects flag
    mask 0x10 through the jump table at 0x97c5f4."""
    if limit_check(obj):
        return False
    # The tag selects through the jump table only once the
    # limit passes: a float 13.0 hash-equalled tag 13 and took
    # its mask.  An unknown exact tag keeps the counter path.
    # 0x61b1949: movzbl 0x0(%rbp),%edx reads tag as an unsigned byte.
    tag = _byte(tag, "gate tag")
    mask = _get_strict(TAG_MASK, tag)
    if mask is not None and _qword(obj.flags18, "flag bits") & mask:
        return False
    counter = (_qword(obj.counter30, "throttle counter") + 1) & MASK64
    limit10 = _qword(obj.limit10, "throttle limit")
    obj.counter30 = counter
    if counter < limit10:
        return False
    obj.counter30 = 0
    return True


def pick_handler(links):
    """The chain walk of the tag-13 query: links are the vtable
    slot +0x98 values of the ten links reachable via +0x20 from
    *(obj). Returns the index of the first link whose slot
    differs from the walker, or 9 when all nine comparisons pass
    (the tenth link's slot is then called unconditionally). Three
    links shallower than the tag-3/tag-4 queries, whose walk
    compares twelve links and calls the thirteenth."""
    # The links are the exact list of slot qwords, as in
    # build_s2/build_s3: a tuple/dict/bytes spelling was walked
    # as if it were the chain, a list subclass could lie through
    # __len__/__getitem__ about slots never stored, and a
    # generator/None crashed raw in len().
    if type(links) is not list:
        raise ValueError("handler links must be an exact list")
    if len(links) < 10:
        raise ValueError("the walk needs ten reachable links")
    for i in range(9):
        if _qword(links[i], "handler slot") != WALKER:
            return i
    return 9


def build_s2(elements):
    """The tag-13 query's first per-element string: one LE32 per
    element, each the u32 returned by virtual slot +0x18 on the
    element. `elements` is a list of zero-argument callables."""
    if type(elements) is not list:
        raise ValueError("elements must be an exact list")
    for slot18 in elements:
        if not callable(slot18):
            raise ValueError("slot +0x18 must be callable")
    out = bytearray()
    for slot18 in elements:
        value = _dword(slot18(), "slot +0x18 return")
        check_append_room(len(out), 4)
        out += struct.pack("<I", value)
    return bytes(out)


def build_s3(records):
    """The tag-13 query's second per-record string: one
    ULEB128(len) || data per 16-byte {data, length} record. The
    length is encoded from its low 32 bits while the full length
    is appended; each pair is appended unconditionally, even for
    a zero length."""
    if type(records) is not list:
        raise ValueError("records must be an exact list")
    out = bytearray()
    for record in records:
        if type(record) is not tuple or len(record) != 2:
            raise ValueError("record must be an exact (data, length) pair")
        data, length = record
        if type(data) is not bytes:
            raise ValueError("record data must be exact bytes")
        length = _exact(length, "record length")
        if length < 0:
            raise ValueError("record length must not be negative")
        if length > len(data):
            raise ValueError("record length exceeds supplied data")
        encoded = uleb128(length & 0xFFFFFFFF)
        check_append_room(len(out), len(encoded))
        out += encoded
        check_append_room(len(out), length)
        out += data[:length]
    return bytes(out)


def build_message_tag13(records, elements):
    """The tag-13 query's message: mask8 || LE32(count) ||
    ULEB128(len(S2)) || S2 || ULEB128(len(S3)) || S3. The mask
    has bits 8, 9 and 10 (0x700); count is the number of records
    (equal to the number of elements on this path); the two
    lengths are encoded from their low 32 bits."""
    if len(records) != len(elements):
        raise ValueError("record and element counts differ")
    mask = 0
    for bit in (8, 9, 10):
        mask, _ = set_bit(mask, bit)
    s2 = build_s2(elements)
    s3 = build_s3(records)
    out = bytearray()
    check_append_room(len(out), 8)
    out += struct.pack("<Q", mask)
    check_append_room(len(out), 4)
    out += struct.pack("<I", len(records) & 0xFFFFFFFF)
    encoded_s2 = uleb128(len(s2) & 0xFFFFFFFF)
    check_append_room(len(out), len(encoded_s2))
    out += encoded_s2
    check_append_room(len(out), len(s2))
    out += s2
    encoded_s3 = uleb128(len(s3) & 0xFFFFFFFF)
    check_append_room(len(out), len(encoded_s3))
    out += encoded_s3
    check_append_room(len(out), len(s3))
    out += s3
    return bytes(out)


def frame(handler_return, tag, message):
    """The 0x61b1260 frame builder: raw8(return) || byte(tag) ||
    LE32(len(message)) || message."""
    out = bytearray()
    check_append_room(len(out), 8)
    out += struct.pack("<Q", _qword(handler_return, "handler return"))
    check_append_room(len(out), 1)
    out.append(_byte(tag, "frame tag"))
    if type(message) is not bytes:
        raise ValueError("frame message must be exact bytes")
    check_append_room(len(out), 4)
    out += struct.pack("<I", len(message) & MASK32)
    check_append_room(len(out), len(message))
    out += message
    return bytes(out)


def zero_out_record():
    """The out record the query writes on the gate-true path:
    u32 0 at +0x00, u16 0 at +0x04, qword 0 at +0x08."""
    return {"u32": 0, "u16": 0, "qword": 0}


def error_out_record():
    """The out record the query writes on the count-mismatch
    path: u32 2 at +0x00, u16 0 at +0x04, and at +0x08 a pointer
    to a heap buffer holding MISMATCH_MESSAGE (modelled here as
    the message bytes themselves). Bytes 6..7 of the record are
    never written on this path."""
    return {"u32": MISMATCH_CODE, "u16": 0, "qword": MISMATCH_MESSAGE}


def tag13_query(obj, records, elements, handler=None, deliver=None):
    """The tag-13 inner query end to end. `records` is a list of
    (data bytes, length) pairs (the 16-byte-record range);
    `elements` is a list of zero-argument callables standing in
    for the virtual slot +0x18 call on each element of the
    qword range; `handler(link_index)` stands in for the
    chain-walk slot call and returns the handler's qword;
    `deliver(out, target, frame_bytes)` stands in for the
    target's virtual slot +0x10 and fills the out record.
    Returns (out record dict, frame bytes or None)."""
    if len(records) != len(elements):
        message = join_mismatch_message(MISMATCH_MESSAGE, b"")
        out = error_out_record()
        assert out["qword"] == message
        return out, None
    out = zero_out_record()
    if not gate(obj, 13):
        return out, None
    index = pick_handler(obj.chain_head)
    value = handler(index)
    message = build_message_tag13(records, elements)
    framed = frame(value, 13, message)
    deliver(out, obj.target, framed)
    return out, framed
