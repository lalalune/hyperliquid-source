"""Model of node #115 MessagePack string writer 0x57cf5d0
(RE-001).

The routine appends one byte string to the node's shared byte
buffer in MessagePack str format: a header whose form is chosen
by the string length, then the payload bytes verbatim. Its own
FDE is 0x57cf5d0..0x57cf85a (650 bytes); it is reached by 903
direct calls in 440 caller FDEs and by nothing else (no tail
jumps, no stored pointers, no relocations naming it).

Pinned layout and contract (see
research/work-items/RE-001-msgpack-write-str-cf5d0-115/):

- rdi points at the buffer descriptor: +0x00 capacity in bytes,
  +0x08 data pointer, +0x10 current length. The descriptor is the
  same triple the buffer growth routine 0x5963a10 serves. This
  routine reads all three fields and stores the running length
  at +0x10 after every step; it never stores capacity or the
  data pointer itself (only the growth routine does).
- rsi = payload bytes pointer. rdx = payload length in bytes:
  the header decision reads only its low 32 bits (the compares
  are on %ebx/%ebp), while the payload capacity check and the
  memcpy count use the full 64-bit value in %rbx.
- The header, by the 32-bit length L:
    L < 0x20:      one byte, 0xa0 | L            (fixstr)
    L < 0x100:     0xd9, then L as one byte      (str 8)
    L < 0x10000:   0xda, then L big-endian u16   (str 16)
    otherwise:     0xdb, then L big-endian u32   (str 32)
- Append protocol: before every store of n bytes (n is 1, 2 or
  4 for the header pieces, the full string length for the
  payload) the routine compares the remaining capacity
  (capacity - length, a qword subtraction compared unsigned:
  je at 0x57cf5f0/0x57cf61a/0x57cf633/0x57cf654/0x57cf692, jbe at
  0x57cf677/0x57cf6b1, ja at 0x57cf6cc) with n; when remaining < n
  it calls the growth routine 0x5963a10 with (descriptor, current length,
  additional = n, rcx = 1, r8 = 1), reloads the data pointer
  and length, and stores without re-checking. The payload is a
  single memcpy through GOT slot 0x64df508
  (memcpy@GLIBC_2.14), skipped entirely when the length is 0.
- The single exit stores the constant pair rax = 2, rdx = 0
  and returns. There is no error path and no landing pad in the
  body: the FDE sits under CIE 0 (augmentation "zR") with
  augmentation length 0, so the routine has no LSDA.

The growth routine's body is cited, not pinned, by this packet
(it is the subject of the RE-001 buffer growth packet); the
model takes growth as an injected callable that receives
(length, additional) and must leave the buffer with capacity
>= length + additional, exactly what the routine assumes.
"""

ROUTINE = 0x57CF5D0
GROWTH_ROUTINE = 0x5963A10
MEMCPY_SLOT = 0x64DF508

RETURN_PAIR = (2, 0)

MASK64 = (1 << 64) - 1


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _qword(value, name):
    # Descriptor fields are native 64-bit qwords: only the low
    # 64 bits exist at +0x00/+0x10, so a re-read wraps modulo
    # 2**64. _exact still rejects bool/non-int first.
    return _exact(value, name) & MASK64


def _bytes_like(value, name):
    # Exact buffer types only: a bytes/bytearray subclass can
    # spell its length/contents through overridden dunders, so
    # the header tier and payload would describe bytes the
    # caller never handed over.
    if type(value) not in (bytes, bytearray, memoryview) or (
            type(value) is memoryview and (value.ndim != 1
                                           or not value.c_contiguous)):
        # A strided/multi-dimensional view would be compacted or
        # flattened by bytes(), spelling a payload/contents the
        # caller never handed over.
        raise ValueError("%s must be a bytes-like buffer" % name)
    # Convert first: len() on a multi-byte-format memoryview
    # counts elements, not the payload bytes.
    return bytes(value)


def header_bytes(length):
    """The MessagePack str header for a length, byte for byte.

    The decision reads only the low 32 bits of the length (the
    disassembly compares %ebx/%ebp), so the argument is masked
    first; the tiers and the big-endian length stores are the
    pinned table.
    """
    len32 = _exact(length, "length") & 0xFFFFFFFF
    if len32 < 0x20:
        return bytes([0xA0 | len32])
    if len32 < 0x100:
        return bytes([0xD9, len32])
    if len32 < 0x10000:
        return b"\xda" + len32.to_bytes(2, "big")
    return b"\xdb" + len32.to_bytes(4, "big")


class OutsideAllocation(ValueError):
    """A store the routine makes past the modeled allocation.

    When the descriptor length exceeds its capacity the unsigned
    remaining capacity wraps to a huge qword, so the routine does
    not grow and stores at data + length, outside the allocation.
    The model keeps that no-growth decision but refuses the store
    instead of placing bytes at a guessed offset."""


class Buffer:
    """The buffer descriptor as this routine sees it.

    capacity (+0x00) and length (+0x10) are counts of bytes;
    data stands in for the allocation behind the +0x08 pointer
    and is always exactly capacity bytes long. grow_requests
    records every (length, additional) pair handed to the
    growth callable, in order.
    """

    def __init__(self, capacity=0, contents=b""):
        capacity = _exact(capacity, "capacity")
        if capacity < 0 or capacity > MASK64:
            # Capacity is the descriptor qword at +0x00: a wider
            # spelling has no native value, and bytearray(capacity)
            # below would crash raw with OverflowError (or attempt
            # an unbounded allocation) instead of refusing.
            raise ValueError("capacity must be an unsigned 64-bit integer")
        contents = _bytes_like(contents, "contents")
        # Contents longer than the capacity break the descriptor
        # invariant (data is exactly capacity bytes): the slice
        # store below would silently extend data past capacity
        # and length would start beyond it. An assert is not a
        # guard -- it vanishes under python -O.
        if len(contents) > capacity:
            raise ValueError("contents longer than capacity")
        self.capacity = capacity
        self.data = bytearray(capacity)
        self.data[:len(contents)] = contents
        self.length = len(contents)
        self.grow_requests = []

    def bytes(self):
        # Re-read the descriptor exactly: a bool length would
        # slice one byte, a subclass data spell its contents,
        # and a length past the allocation silently truncate.
        if type(self.data) is not bytearray:
            raise ValueError("buffer data is not an exact bytearray")
        length = _exact(self.length, "length")
        if length < 0 or length > len(self.data):
            raise ValueError("buffer length outside its allocation")
        return bytes(self.data[:length])


def pinned_growth(buf):
    """A growth callable with the 0x5963a10 policy for element
    size 1, as pinned by the buffer growth packet: new capacity
    is max(2 * capacity, length + additional, 8). Returns a
    callable taking (length, additional)."""

    if type(buf) is not Buffer:
        raise ValueError("growth target is not an exact Buffer")

    def grow(length, additional):
        # The descriptor fields and the request are byte counts:
        # read them exactly and refuse negatives, which would
        # otherwise copy a truncated prefix (data[:negative])
        # into a capacity the request never asked for.
        capacity = _exact(buf.capacity, "capacity")
        buf_length = _exact(buf.length, "length")
        length = _exact(length, "length")
        additional = _exact(additional, "additional")
        if capacity < 0 or buf_length < 0 or length < 0 \
                or additional < 0:
            raise ValueError("growth counts must be non-negative")
        if type(buf.data) is not bytearray \
                or buf_length > len(buf.data):
            raise ValueError("buffer descriptor is inconsistent")
        new_capacity = max(2 * capacity, length + additional, 8)
        if new_capacity > MASK64:
            # The grown capacity is stored back into the +0x00
            # qword: a request past 64 bits (e.g. length 1 << 64,
            # or doubling a capacity above 2**63) cannot be
            # spelled natively, and bytearray(new_capacity) would
            # crash raw with OverflowError instead of refusing
            # before any allocation is attempted.
            raise ValueError(
                "growth capacity exceeds an unsigned 64-bit integer")
        new_data = bytearray(new_capacity)
        new_data[:buf_length] = buf.data[:buf_length]
        buf.data = new_data
        buf.capacity = new_capacity

    return grow


def write_str(buf, payload, grow):
    """Append payload to buf in MessagePack str format.

    grow(length, additional) is the growth step: it is invoked
    exactly when a store of additional bytes would not fit, with
    the current length, and must leave capacity >= length +
    additional. Returns the routine's constant pair (2, 0).
    The payload length drives the header through its low 32
    bits and the payload step at full width, as pinned.
    """
    # The descriptor is the modelled Buffer: a duck-typed or
    # subclass object can spell capacity/length/data through
    # properties, answering differently at the capacity check
    # and the store, and a non-list grow_requests crashes raw
    # on append after the decision to grow was taken.
    if type(buf) is not Buffer:
        raise ValueError("buf is not an exact Buffer")
    if type(buf.data) is not bytearray:
        raise ValueError("buffer data is not an exact bytearray")
    if type(buf.grow_requests) is not list:
        raise ValueError("grow_requests is not an exact list")
    payload = _bytes_like(payload, "payload")
    # Capacity/length are descriptor qwords: re-read them exact
    # and masked to 64 bits before any store, in case they were
    # mutated after Buffer(). E.g. capacity 1 << 64 is qword 0
    # (must grow), capacity -1 is the huge qword MASK64 (must
    # not grow), length (1 << 64) + 2 appends at offset 2.
    buf.capacity = _qword(buf.capacity, "capacity")
    buf.length = _qword(buf.length, "length")
    full_length = len(payload)
    header = header_bytes(full_length)

    def ensure(n):
        # remaining = capacity - length as a wrapped qword, compared
        # unsigned: length > capacity never grows.
        if (buf.capacity - buf.length) & MASK64 < n:
            # Refuse a non-callable growth step before recording
            # the request: appending first would leave a phantom
            # request for a call that never ran, then crash raw.
            if not callable(grow):
                raise ValueError("grow is not callable")
            buf.grow_requests.append((buf.length, n))
            grow(buf.length, n)
            # The routine reloads the descriptor after growth;
            # those fields are qwords again on re-read. The
            # growth contract is capacity >= length + n with the
            # allocation to match: a step that leaves less (or
            # swaps in a non-bytearray data) must refuse here,
            # before the store, not store into a descriptor the
            # routine would never see after a real growth.
            buf.capacity = _qword(buf.capacity, "capacity")
            buf.length = _qword(buf.length, "length")
            if type(buf.data) is not bytearray \
                    or (buf.capacity - buf.length) & MASK64 < n \
                    or buf.length + n > len(buf.data):
                raise ValueError(
                    "growth left capacity below length + additional")

    def put(start, chunk):
        if start + len(chunk) > len(buf.data):
            raise OutsideAllocation(
                "store of %d bytes at offset %#x outside %d-byte "
                "allocation" % (len(chunk), start, len(buf.data)))
        buf.data[start:start + len(chunk)] = chunk

    def store(chunk):
        ensure(len(chunk))
        put(buf.length, chunk)
        buf.length = (buf.length + len(chunk)) & MASK64

    # Snapshot for rollback: a growth failure after the header
    # store must not leave a partial record in the buffer, or a
    # retry would append a second header over the orphan one.
    saved = (bytes(buf.data), buf.capacity, buf.length,
             list(buf.grow_requests))
    try:
        # Header: the first byte is stored alone; the length bytes
        # of the str 8 / str 16 / str 32 forms follow as one store
        # of 1, 2 or 4 bytes, matching the body's store boundaries
        # (and therefore its growth-request boundaries).
        store(header[:1])
        if len(header) > 1:
            store(header[1:])
        # Payload: one capacity decision for the whole string, then
        # a single memcpy; a zero-length payload skips both.
        if full_length:
            ensure(full_length)
            put(buf.length, payload)
            buf.length = (buf.length + full_length) & MASK64
    except BaseException:
        buf.data = bytearray(saved[0])
        buf.capacity, buf.length = saved[1], saved[2]
        buf.grow_requests = saved[3]
        raise
    return RETURN_PAIR
