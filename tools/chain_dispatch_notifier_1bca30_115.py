"""Model of node #115 routine 0x61bca30 (FDE 0x61bca30..0x61bcd5a)
and its expected-slot walker 0x5d4d490, ULEB128 encoder 0x61bd410 and
frame builder 0x61b1260.

The routine resolves a handler from a +0x20 chain, builds a message
from a runtime tag string, frames the handler's return value, and
delivers the frame through a virtual call.  Everything here is pinned
to the disassembly in
research/work-items/RE-001-chain-dispatch-notifier-1bca30-115/;
see that packet's README.md for the field map and the per-branch
derivation.  The model records an observable-effect trace instead of
touching real memory: handler selection, message bytes, frame bytes,
the delivery record and the frees are trace entries, in the order
the routine produces them.

Chain layout (subobject at rsi):
  +0x00  chain head pointer (links continue at link +0x20)
  +0x28  delivery-target object (vtable slot +0x10 is the deliver call)
Each link's handler is its vtable slot +0x98.  The global at
0x64ecf80 holds 0x5d4d490 after relocation (RELATIVE, addend
0x5d4d490); that is the expected slot value for the head link.

0x61bca30 walk rule (four comparisons, fifth link unconditional):
  slot(head) vs *(0x64ecf80); then slot(link k) vs slot(link k-1)
  for k = 1, 2, 3; the first mismatch selects that link; if all four
  comparisons pass, link 4 is selected.  The selected link's slot
  function is called with (link, rsi, rbx = &message); its return
  value is saved and framed.

0x5d4d490 walk rule (eight comparisons, ninth link unconditional):
  starts at *(rdi + 0x20); slot(link k) vs the previous slot for
  k = 1..8, the first comparison against *(0x64ecf80); the first
  mismatch tail-jumps to that link's slot; if all eight pass, the
  ninth link's slot is tail-jumped to.  No stack frame, no return.

Message (string at rsp+0x68):
  ULEB128(len(tag)) || tag bytes || LE32(8) || LE32(1)
  where tag is the BSS std::string at 0x6508800 (data +0x00,
  size +0x08); its bytes are not retained in the file, so callers
  supply the tag.  Each append requires its length to be at most
  0x3fffffffffffffff - size, else __throw_length_error.

Frame (0x61b1260, value block at rsp+0x50):
  raw 8 bytes of the return value || one flag byte (1) ||
  LE32(len(message)) || message bytes
  The flag byte is the value block's +0x08 byte, set to 1 by the
  routine; the message string fields are the block's +0x18/+0x20.

Delivery: virtual call slot +0x10 on the object at *(rsi + 0x28)
with (rdi = owner, rsi = that object, rdx = &{data, size} view of
the framed string).  The target is virtual and not pinned to one
address, so the model records the delivery as data.

Teardown: the frame string (rsp+0x30) is released first
(0x61bcc3a..0x61bcc4d), then the message string (rsp+0x68,
0x61bcc52..0x61bcc65).  Each operator delete is skipped while the
string still uses its inline buffer (je at 0x61bcc42 / 0x61bcc5a).

Caller (FDE 0x61bcde0..0x61bcee4, sole call site 0x61bcebd):
  when *(rbx + 0x60) is non-null it writes the header (11, 0, 0)
  into the owner and skips the notify; when null it allocates a
  0x30-byte subobject, builds it with 0x61bc290, stores it at
  *(rbx + 0x60) with byte *(rbx + 0x68) = 1, then calls 0x61bca30
  exactly once and afterwards calls 0x60d52f0 on (rsi + 0x20).
"""


def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

MAX_STRING = 0x3FFFFFFFFFFFFFFF
SSO_CAPACITY = 15  # std::string inline buffer, excluding the NUL
EXPECTED_SLOT = 0x5D4D490
TAG_GLOBAL = 0x6508800
EXPECTED_GLOBAL = 0x64ECF80
MASK64 = (1 << 64) - 1


class LengthError_(ValueError):
    """__throw_length_error (PLT 0x63f0de0)."""


def _qword(value, name):
    _require_fields('MASK64')
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def append_checked(size, add):
    """Mirror one length guard: the append is allowed exactly when
    add <= 0x3fffffffffffffff - size, else the length error fires."""
    # size/add are size_t qwords: read at native width so a negative
    # spelling wraps huge and trips the guard instead of returning a
    # negative size; bool/float/subclass spellings refuse outright.
    _require_fields('LengthError_', 'MAX_STRING', '_qword')
    size = _qword(size, "append size")
    add = _qword(add, "append length")
    if add > MAX_STRING - size:
        raise LengthError_("basic_string::append")
    return size + add


def uleb128_encode(value):
    """0x61bd410: ULEB128 of a u32 into the output, returns the bytes.
    1 byte to 0x7f, 2 to 0x3fff, 3 to 0x1fffff, 4 to 0xfffffff,
    5 above; the fifth byte holds value >> 28."""
    # esi is an exact u32: bool/subclass spellings must not alias 1.
    if type(value) is not int:
        raise ValueError("uleb128 input is a u32 (esi)")
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("uleb128 input is a u32 (esi)")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _bytes_like(value, name):
    # The tag/message is a byte string: a str/list spelling crashed
    # raw in the join, and a wider-element memoryview would be
    # flattened into a different byte string than it spells.
    # Exact buffers only: a bytes/bytearray subclass can spell a
    # length its buffer never held through __len__ (the length
    # prefix would name bytes the join never writes) or spell the
    # contents through __buffer__, so snapshot exact buffers to
    # plain bytes the prefix and the join both measure.
    if type(value) in (bytes, bytearray):
        return bytes(value)
    if type(value) is memoryview and value.ndim == 1 \
            and value.format in (None, "B", "b", "c"):
        try:
            return value.cast("B")
        except (TypeError, ValueError):
            raise ValueError(
                "%s must be a contiguous byte string" % name)
    raise ValueError("%s must be a byte string" % name)


def build_message(tag):
    """0x61bca30 message phase: varint(len(tag)) || tag ||
    LE32(8) || LE32(1), with a length guard before each append."""
    _require_fields('_bytes_like', 'append_checked', 'uleb128_encode')
    tag = _bytes_like(tag, "tag")
    size = 0
    parts = []
    # 0x61bcb18 forwards r14d to the encoder. The append keeps r14.
    length = len(tag)
    encoded = uleb128_encode(length & 0xFFFFFFFF)
    size = append_checked(size, len(encoded))
    parts.append(encoded)
    size = append_checked(size, length)
    parts.append(tag)
    size = append_checked(size, 4)
    parts.append((8).to_bytes(4, "little"))
    size = append_checked(size, 4)
    parts.append((1).to_bytes(4, "little"))
    return b"".join(parts)


def build_frame(value, flag, message):
    """0x61b1260: raw 8 bytes of value || one flag byte ||
    LE32(len(message)) || message, with a length guard before
    each append."""
    _require_fields('_bytes_like', '_qword', 'append_checked')
    message = _bytes_like(message, "message")
    value = _qword(value, "frame value")
    if type(flag) is not int:
        raise ValueError("flag must be an exact integer")
    flag &= 0xFF
    size = 0
    parts = []
    raw = value.to_bytes(8, "little")
    size = append_checked(size, 8)
    parts.append(raw)
    size = append_checked(size, 1)
    parts.append(bytes([flag]))
    size = append_checked(size, 4)
    # 0x61b12fc stores eax. 0x61b131f reloads the full append size.
    parts.append((len(message) & 0xFFFFFFFF).to_bytes(4, "little"))
    size = append_checked(size, len(message))
    parts.append(message)
    return b"".join(parts)


def _select(slots, expected, comparisons):
    # The chain is an indexable of slot qwords (a plain list or the
    # pinned lazy indexable): a bytes/str spelling was read as its
    # byte/character values and a dict as its integer keys, either
    # selecting a link the chain never held.
    # A list/tuple subclass spells the chain through
    # __getitem__/__len__ (selecting a link its stored slots never
    # held); the exact containers and the pinned lazy indexable
    # (a plain object with __len__/__getitem__) stay accepted.
    _require_fields('_qword')
    if isinstance(slots, (str, bytes, bytearray, memoryview, dict, set, frozenset)) \
            or (isinstance(slots, (list, tuple))
                and type(slots) is not list
                and type(slots) is not tuple) \
            or not hasattr(slots, "__len__") \
            or not hasattr(slots, "__getitem__"):
        raise ValueError("slots must be an indexable chain of slots")
    previous = _qword(expected, "expected slot")
    for index in range(comparisons + 1):
        # The pinned lazy indexable spells the chain
        # through __len__/__getitem__: a length that is
        # not an exact count, or a getitem that raises
        # for an index the length claims exists, crashed
        # raw (TypeError/IndexError) instead of refusing
        # like a missing link.
        try:
            count = len(slots)
        except Exception:
            raise ValueError("slots length is unreadable") from None
        if type(count) is not int or count < 0:
            raise ValueError("slots length is not an exact count")
        if index >= count:
            raise ValueError("missing chain link %d" % index)
        try:
            raw_slot = slots[index]
        except Exception:
            raise ValueError(
                "missing chain link %d" % index) from None
        slot = _qword(raw_slot, "slot")
        if index == comparisons or slot != previous:
            # The mismatch paths use the register already loaded. The
            # final unconditional call/jump still reads the last slot.
            return index, slot
        previous = slot


def walk_chain(slots, expected=EXPECTED_SLOT):
    """0x61bca30 compares up to four slots starting at the head."""
    _require_fields('_select')
    return _select(slots, expected, 4)[0]


def walk_expected(slots, expected=EXPECTED_SLOT):
    """0x5d4d490 compares up to eight slots starting after the head."""
    _require_fields('_select')
    return _select(slots, expected, 8)[0]


def dispatch(chain_slots, tag, value, owner, target, flag=1,
             expected=EXPECTED_SLOT):
    """End-to-end trace of one 0x61bca30 call: select the handler
    link, build the message, frame the handler's return value, and
    record the delivery.  The slot-0x98 handler itself is virtual,
    so its return value is supplied as `value`."""
    _require_fields('SSO_CAPACITY', '_select', 'build_frame',
                    'build_message')
    trace = []
    selected, slot = _select(chain_slots, expected, 4)
    trace.append(("select", selected, slot))
    message = build_message(tag)
    trace.append(("message", message))
    frame = build_frame(value, flag, message)
    trace.append(("frame", frame))
    trace.append(("deliver", owner, target,
                  {"data": frame, "size": len(frame)}))
    # 0x61bcc42 / 0x61bcc5a skip the delete for an inline buffer.
    # The frame is at least 13 + 9 bytes, so it is always on the heap.
    if len(frame) > SSO_CAPACITY:
        trace.append(("free", "frame"))
    if len(message) > SSO_CAPACITY:
        trace.append(("free", "message"))
    trace.append(("return", owner))
    return trace


def caller_once(slot_present, chain_slots, tag, value, owner, target):
    """One call of the sole caller (FDE 0x61bcde0..0x61bcee4):
    with the slot present it writes the header and skips the
    notify; with the slot null it builds the subobject and then
    runs the dispatch above."""
    _require_fields('dispatch')
    if type(slot_present) is not bool:
        raise ValueError("slot_present must be an exact bool")
    if slot_present:
        return [("header_write", owner, (11, 0, 0)),
                ("call_60d52f0",), ("return", owner)]
    trace = [("construct_subobject", 0x30),
             ("store_slot",), ("flag_byte", 1)]
    trace.extend(dispatch(chain_slots, tag, value, owner, target))
    trace.append(("call_60d52f0",))
    return trace
