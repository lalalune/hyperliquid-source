"""Model of the node #115 string move helper at 0x5d49a10.

A string object is three fields: a pointer, a size, and a
capacity-or-inline slot. The object is inline (short-string
optimization) exactly when its pointer equals its own inline
buffer address; otherwise the pointer names a heap buffer whose
usable length is capacity + 1 (the extra byte holds the NUL).

move_assign(dst, src) implements the helper exactly as traced
from the disassembly:

* Heap source: the destination takes over the source's heap
  buffer, size, and capacity. The source is left empty: it takes
  the destination's old heap buffer when the destination was
  heap-allocated (that buffer keeps its bytes except byte 0,
  which is set to NUL, and its capacity), and it becomes an
  empty inline string (its own inline buffer, byte 0 NUL) when
  the destination was inline or had a null pointer. The
  destination's old inline bytes are simply abandoned.
* Inline source: the destination keeps its own buffer and
  capacity; the source's bytes are copied into it (a one-byte
  source takes the single-byte fast path, an empty source
  writes only the NUL), the destination size becomes the
  source size, and a NUL is written just past the copied
  bytes. The source is left empty: size 0, byte 0 NUL, pointer
  and capacity unchanged.
* Self move (dst is src): the string is emptied -- size 0 and
  byte 0 NUL, pointer and capacity unchanged -- except that a
  null pointer becomes the inline buffer address first. This
  is what the code does; it is not smoothed over.

The helper returns nothing. Guards raise where the binary
would dereference unchecked memory (a null destination
pointer on the inline-source copy path, or a destination
buffer too small for the copied bytes); live strings never
hit those paths, because a heap buffer always holds at
least 16 bytes and an inline source holds at most 15.
"""

INLINE_CAPACITY = 15
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a size/capacity field at native qword width.

    Only an exact int is a qword spelling: bool, float and int
    subclasses (whose __and__/__eq__ could alias the field) refuse,
    while wide exact ints still wrap to the native width.
    """
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _exact_bytes(name, value):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes: %r" % (name, value))
    return value


def _exact_bool(name, value):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool: %r" % (name, value))
    return value


def _is_inline_ptr(ptr):
    return type(ptr) is str and ptr == "inline"


def _check_inline_buf(obj, name):
    if type(obj.inline_buf) is not bytearray or len(obj.inline_buf) != 16:
        raise ValueError("%s inline buffer is not 16 exact bytes" % name)
    return obj.inline_buf


def _check_heap_buffer(buf, name):
    """A heap pointer names an exact HeapBuffer holding capacity + 1
    exact bytes; anything else would fault or alias mid-move."""
    if type(buf) is not HeapBuffer:
        raise ValueError("%s pointer is not a heap buffer: %r"
                         % (name, buf))
    capacity = _qword(name + " buffer capacity", buf.capacity)
    if type(buf.data) is not bytearray or len(buf.data) != capacity + 1:
        raise ValueError("%s heap buffer does not hold capacity + 1 "
                         "exact bytes" % name)
    return capacity


def _check_ptr(obj, name):
    """Classify a string pointer exactly: None, inline, or heap."""
    if obj.ptr is None or _is_inline_ptr(obj.ptr):
        return obj.ptr
    _check_heap_buffer(obj.ptr, name)
    return obj.ptr


class HeapBuffer:
    """A heap string buffer of capacity + 1 bytes (extra: NUL)."""

    def __init__(self, data=b"", capacity=None):
        data = _exact_bytes("data", data)
        if capacity is None:
            capacity = max(INLINE_CAPACITY, len(data))
        capacity = _qword("capacity", capacity)
        if len(data) > capacity:
            # The buffer holds capacity + 1 bytes including the NUL;
            # longer data has nowhere to go (it used to leak an
            # IndexError from the NUL store past the buffer).
            raise ValueError("data longer than heap capacity")
        self.capacity = capacity
        self.data = bytearray(capacity + 1)
        self.data[:len(data)] = data
        self.data[len(data)] = 0

    def content(self):
        return bytes(self.data)


class StringObj:
    """A modeled string object: pointer, size, capacity/inline."""

    def __init__(self, data=b"", heap=False, capacity=None,
                 null_pointer=False):
        data = _exact_bytes("data", data)
        heap = _exact_bool("heap", heap)
        null_pointer = _exact_bool("null_pointer", null_pointer)
        self.inline_buf = bytearray(16)
        if null_pointer:
            self.ptr = None
            self.buf = None
            self.size = len(data)
            self.capacity = capacity
            return
        if heap or len(data) > INLINE_CAPACITY:
            self.buf = HeapBuffer(data, capacity)
            self.ptr = self.buf
            self.capacity = self.buf.capacity
        else:
            self.buf = None
            self.ptr = "inline"
            self.capacity = None
            self.inline_buf[:len(data)] = data
            self.inline_buf[len(data)] = 0
        self.size = len(data)

    @property
    def is_inline(self):
        return _is_inline_ptr(self.ptr)

    def buffer(self):
        """The bytearray the pointer currently names."""
        if self.ptr is None:
            return None
        if _is_inline_ptr(self.ptr):
            return _check_inline_buf(self, "string")
        _check_heap_buffer(self.ptr, "string")
        return self.ptr.data

    def content(self):
        """The string's bytes as the binary would expose them."""
        buf = self.buffer()
        if buf is None:
            return b""
        size = _qword("size", self.size)
        if size > len(buf) - 1:
            # A size past the buffer (inline size over 15, heap size
            # over capacity) names bytes the string does not hold;
            # slicing would silently truncate instead of refusing.
            raise ValueError("size past the string buffer")
        return bytes(buf[:size])


def move_assign(dst, src):
    """Move src into dst, following 0x5d49a10 branch for branch."""
    if type(dst) is not StringObj or type(src) is not StringObj:
        raise ValueError("move operands must be exact StringObj")
    if dst is src:
        _check_ptr(dst, "dst")
        if dst.ptr is None:
            _check_inline_buf(dst, "dst")
            dst.ptr = "inline"
        buf = dst.buffer()
        dst.size = 0
        buf[0] = 0
        return None
    # Classify both pointers exactly before any store, so a
    # malformed pointer refuses with both strings untouched
    # instead of faulting halfway through the exchange.
    _check_ptr(dst, "dst")
    _check_ptr(src, "src")
    if src.ptr is None:
        # A null source is neither the heap arm nor the inline
        # arm; the copy path used to fabricate bytes from the
        # source's inline buffer.
        raise ValueError("null source pointer")
    src_heap = not _is_inline_ptr(src.ptr)
    if src_heap:
        old_ptr = dst.ptr
        # Capacity is read only when the old buffer is heap (it is
        # handed to src); inline/null destinations never read it.
        old_cap = (_qword("capacity", dst.capacity)
                   if old_ptr is not None
                   and not _is_inline_ptr(old_ptr)
                   else None)
        if old_cap is not None and old_cap != old_ptr.capacity:
            raise ValueError("dst capacity does not name its buffer")
        old_buf = dst.buffer()
        new_buf = src.ptr
        new_size = _qword("size", src.size)
        new_cap = _qword("capacity", src.capacity)
        if new_cap != new_buf.capacity:
            raise ValueError("src capacity does not name its buffer")
        if new_size > new_cap:
            raise ValueError("src size past its heap capacity")
        if old_ptr is None or _is_inline_ptr(old_ptr):
            # src becomes inline-empty: its inline buffer is
            # written, so read its shape before the exchange.
            _check_inline_buf(src, "src")
        dst.ptr = new_buf
        dst.size = new_size
        dst.capacity = new_cap
        if old_ptr is None or _is_inline_ptr(old_ptr):
            src.ptr = "inline"
            src.capacity = None
            src.size = 0
            src.inline_buf[0] = 0
        else:
            src.ptr = old_ptr
            src.capacity = old_cap
            src.size = 0
            old_buf[0] = 0
        return None
    # Inline source: copy into the destination's own buffer. An
    # inline source holds at most 15 bytes; a larger size used to
    # copy the 16 inline bytes and leave stale destination bytes
    # inside the claimed size.
    size = _qword("size", src.size)
    if size > INLINE_CAPACITY:
        raise ValueError("inline source size past 15 bytes")
    _check_inline_buf(src, "src")
    dst_buf = dst.buffer()
    if dst_buf is None:
        raise ValueError("null destination pointer on copy path")
    if size > len(dst_buf) - 1:
        raise ValueError("destination buffer too small for copy")
    dst_buf[:size] = src.inline_buf[:size]
    dst.size = size
    dst_buf[dst.size] = 0
    src.size = 0
    src.inline_buf[0] = 0
    return None
