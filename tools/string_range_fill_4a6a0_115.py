"""Model of node #115 string range-fill, 0x5d4a6a0..0x5d4a743 (RE-001).

The routine fills a libstdc++-layout string object from a byte range
(rdi = destination object, rsi = begin, rdx = end, exclusive; the
length is end - begin). The object layout pinned by the disassembly
is: +0x00 data pointer, +0x08 size, +0x10 capacity. The routine
itself reads the destination's +0x00 pointer as the writable buffer;
callers observed in the census set that pointer to the object's own
inline buffer (destination + 0x10) before calling, i.e. a fresh
small-string object.

Pinned algorithm (see research/work-items/RE-001-string-range-fill-4a6a0-115/):

1. Length at most 15: copy the range into the buffer the +0x00
   pointer already names. A one-byte range takes a single-byte copy
   (0x5d4a6d7); any other length takes memcpy (0x5d4a729), and the
   empty range copies nothing. The +0x10 capacity field is not
   touched on this path, and no allocation or free runs.
2. Length at least 16: call the string _M_create PLT stub with the
   length as the capacity variable and old capacity 0, store the
   returned pointer to +0x00 and the (updated) capacity to +0x10,
   then memcpy the range into the new buffer. The exact capacity
   _M_create chooses is not pinned by this routine's excerpt, only
   that it is at least the length; the model records capacity as
   at least the length and tests assert only that bound.
3. Common tail: store the length to +0x08 and a NUL byte at
   buffer + length, then return the destination pointer. The
   routine never frees a previous buffer: on the long path a
   previous heap pointer in +0x00 is simply replaced.
4. Stack-canary check, then return.

The model requires the short-path precondition the callers
establish: the +0x00 pointer must name a buffer of at least
length + 1 bytes (the fresh inline buffer satisfies this for
lengths up to 15). The model raises ValueError when a short copy
would overflow the supplied buffer, as a model-only guard, not a
binary claim (the binary copies with no check).
"""

SSO_LIMIT = 15
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read the +0x08 size field at native qword width."""
    # Exact int only: an int subclass __and__ could spell a
    # different qword than its face value when masked below.
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: a str-subclass key hash-equals buffer/size/inline/
    # abandoned_heap_buffer, so a bare `in`/index read spelled
    # the field from a key nobody stored under that name. A
    # deleted or respelled field is a malformed spelling like
    # any other: refuse with ValueError instead of crashing raw
    # with AttributeError on the buffer/flag/size reads below.
    state = object.__getattribute__(obj, "__dict__") \
        if hasattr(obj, "__dict__") else None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("string object is missing field %s" % name)


class StringObject:
    """A libstdc++-layout string object as the routine sees it."""

    def __init__(self, buffer=None, size=0, capacity=SSO_LIMIT,
                 inline=True):
        # Fresh objects: buffer is the 16-byte inline area and the
        # data pointer names it. ``buffer`` is a bytearray whose
        # length is the writable area; ``inline`` tracks whether
        # the data pointer names that inline area (True) or a heap
        # allocation (False).
        if buffer is None:
            self.buffer = bytearray(16)
        elif type(buffer) in (bytes, bytearray) or (
                type(buffer) is memoryview and buffer.itemsize == 1
                and buffer.ndim == 1 and buffer.c_contiguous):
            # Exact buffers only, as for the fill source below: a
            # bytes/bytearray subclass can spell the writable area
            # through __buffer__, so bytearray() would install
            # bytes the object never held.
            # A strided view is not the contiguous writable area:
            # bytearray() would compact every other byte into a
            # buffer the object never held. A multi-dimensional
            # (or 0-d) view is C-contiguous yet flattens through
            # bytearray() the same way.
            self.buffer = bytearray(buffer)
        else:
            # bytearray(5) would alias an int buffer to five NUL
            # bytes and bytearray("abc") crashes without an
            # encoding; the buffer is the object's writable area,
            # so only a bytes-like area models it.
            raise TypeError("buffer must be bytes-like")
        self.size = size
        self.capacity = capacity
        self.inline = inline
        self.abandoned_heap_buffer = False

    @property
    def data(self):
        return bytes(_field(self, "buffer")[
            :_qword("size", _field(self, "size"))])

    @property
    def terminator(self):
        size = _qword("size", _field(self, "size"))
        buffer = _field(self, "buffer")
        return buffer[size] if size < len(buffer) else None


def fresh_string():
    """A fresh string object as the census callers prepare it."""
    return StringObject()


def string_range_fill(dest, source):
    """Fill ``dest`` from ``source`` bytes, exactly as 0x5d4a6a0 does.

    Returns the destination object. ``source`` may contain NUL
    bytes; the copy is by length, not by terminator.
    """
    # Exact source shapes only: a bytes/bytearray/memoryview
    # subclass can spell its length or contents through the
    # overridden dunders the snapshot below would trust.
    if type(source) not in (bytes, bytearray) and not (
            type(source) is memoryview and source.itemsize == 1):
        raise TypeError("source must be bytes")
    # A strided view is not the contiguous [begin, end) range:
    # bytes() would compact every other byte, filling the string
    # with bytes the range never held. A multi-dimensional
    # (or 0-d) view is C-contiguous yet flattens through
    # bytes() the same way.
    if type(source) is memoryview and (source.ndim != 1
                                       or not source.c_contiguous):
        raise TypeError("source must be contiguous")
    # Snapshot before copying: a bytearray/memoryview source that
    # aliases dest.buffer must not change under the fill.
    source = bytes(source)
    # The destination is the modelled string object: a duck
    # object (or subclass) spelling buffer/inline/size ran the
    # fill and took the stores without being that object.
    if type(dest) is not StringObject:
        raise ValueError("dest must be an exact StringObject")
    buffer = _field(dest, "buffer")
    if type(buffer) is not bytearray:
        raise ValueError("dest buffer must be a bytearray")
    length = len(source)
    if length <= SSO_LIMIT:
        if length + 1 > len(buffer):
            raise ValueError("short copy would overflow the buffer")
        # The short path leaves +0x10 untouched, so the capacity
        # it inherits must already cover the new size: a stale
        # or non-integer capacity (0, -1, "15") left the object
        # claiming size > capacity, a state no libstdc++ string
        # holds and later capacity readers trust. Refuse before
        # the copy; the fresh inline capacity (15) is unchanged.
        capacity = _field(dest, "capacity")
        if type(capacity) is not int or capacity < length:
            raise ValueError("dest capacity below the filled size")
        # Length 1 takes the single-byte path, every other short
        # length takes memcpy; both copy exactly ``length`` bytes.
        buffer[:length] = source
        buffer[length] = 0
        # Capacity untouched on the short path.
    else:
        # _M_create path: the previous +0x00 pointer is replaced
        # without a free. Only a previous heap buffer is thereby
        # abandoned; a fresh inline buffer simply stops being the
        # data pointer, as in a normal SSO-to-heap transition.
        # The inline flag and the abandoned marker are exact
        # bools on this arm (both unread on the short path):
        # truthiness spellings decided whether the previous
        # heap buffer was recorded as abandoned.
        inline = _field(dest, "inline")
        abandoned = _field(dest, "abandoned_heap_buffer")
        if type(inline) is not bool or type(abandoned) is not bool:
            raise ValueError("dest inline/abandoned flags must "
                             "be exact bools")
        if not inline:
            dest.abandoned_heap_buffer = True
        dest.buffer = bytearray(source) + bytearray(1)
        dest.capacity = length  # lower bound only; _M_create may round up
        dest.inline = False
    dest.size = length
    return dest
