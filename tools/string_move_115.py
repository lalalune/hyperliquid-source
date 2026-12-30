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


def _is_null_pointer(value):
    # The string pointer is a qword: a plain integer 0 (or
    # 2**64 wrapping to it) is the null pointer, exactly like
    # None. The "inline" marker and heap buffers stay live.
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _qword(name, value):
    """Read a size/capacity field at native qword width."""
    # Exact int only, like bool: an int subclass can override
    # __and__ and lie about the masked qword (e.g. report a
    # 3-byte source size as 0), so refuse it instead of letting
    # the spelling drive the copy/allocation.
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _exact_bytes(data, name):
    # String contents are raw bytes: a list of ints or a str
    # would spell them through slice assignment/len(), and a
    # bytes subclass through its own dunders.
    if type(data) not in (bytes, bytearray, memoryview) or (
            type(data) is memoryview and (data.ndim != 1
                                          or not data.c_contiguous)):
        # A strided/multi-dimensional view would be compacted or
        # flattened by bytes(), spelling contents the caller
        # never supplied.
        raise ValueError("%s is not exact bytes" % name)
    return bytes(data)


def _slot(obj, name):
    # Only an exact str key in the instance dict is the stored
    # slot: getattr also spelled a deleted slot through a class
    # attribute, and found a str-subclass dict key through hash
    # equality, so the move copied/exchanged against a field
    # nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("string object is missing slot %r" % (name,))


def _ptr_kind(ptr):
    # The pointer slot holds exactly one of: the inline marker,
    # a null spelling, or the modelled heap buffer. Anything
    # else -- a str subclass or an object whose __eq__ answers
    # "inline", a nonzero integer address, a duck-typed buffer
    # -- is a pointer the model never built; reading it through
    # == would take the inline/heap arm on a spelling.
    if type(ptr) is str and ptr == "inline":
        return "inline"
    if _is_null_pointer(ptr):
        return "null"
    if type(ptr) is HeapBuffer:
        return "heap"
    raise ValueError("string pointer is not a modelled pointer")


def _check_heap_buffer(buf):
    """Validate a heap buffer's shape; return its capacity.

    The allocation is exactly capacity + 1 bytes: a data
    bytearray swapped for a shorter/longer one (or a capacity
    rewritten away from the allocation) breaks every later
    size/copy decision that trusts the pair.
    """
    if type(buf) is not HeapBuffer:
        raise ValueError("heap buffer is not an exact HeapBuffer")
    data = _slot(buf, "data")
    if type(data) is not bytearray:
        raise ValueError("heap buffer data is not an exact bytearray")
    capacity = _qword("capacity", _slot(buf, "capacity"))
    if len(data) != capacity + 1:
        raise ValueError(
            "heap buffer data is not capacity + 1 bytes")
    return capacity


def _check_inline_buf(obj):
    buf = _slot(obj, "inline_buf")
    if type(buf) is not bytearray or len(buf) < INLINE_CAPACITY + 1:
        raise ValueError(
            "inline buffer is not an exact 16-byte bytearray")
    return buf


class HeapBuffer:
    """A heap string buffer of capacity + 1 bytes (extra: NUL)."""

    def __init__(self, data=b"", capacity=None):
        data = _exact_bytes(data, "data")
        if capacity is None:
            capacity = max(INLINE_CAPACITY, len(data))
        capacity = _qword("capacity", capacity)
        # Contents longer than the capacity would extend the
        # allocation past capacity + 1 through the slice store
        # below, leaving data/capacity inconsistent.
        if len(data) > capacity:
            raise ValueError("heap contents longer than capacity")
        self.capacity = capacity
        self.data = bytearray(capacity + 1)
        self.data[:len(data)] = data
        self.data[len(data)] = 0

    def content(self):
        # Read the stored allocation exactly, as buffer() does:
        # a data slot mutated to a lone surrogate string died
        # raw in bytes(), a list spelled contents nobody
        # stored, and a deleted slot crashed with AttributeError.
        _check_heap_buffer(self)
        return bytes(_slot(self, "data"))


class StringObj:
    """A modeled string object: pointer, size, capacity/inline."""

    def __init__(self, data=b"", heap=False, capacity=None,
                 null_pointer=False):
        # The arm selectors are plain bools: a truthy spelling
        # ("false", 1) must not choose the heap/null arm.
        if type(heap) is not bool or type(null_pointer) is not bool:
            raise ValueError("heap/null_pointer must be exact bools")
        data = _exact_bytes(data, "data")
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
        # The pointer-equality outcome reads the exact stored
        # pointer, as move_assign/buffer() do: a deleted slot
        # silently answered False (non-inline) and a lone
        # surrogate or nonzero-address spelling did the same,
        # claiming a heap/null arm for a pointer never modelled.
        return _ptr_kind(_slot(self, "ptr")) == "inline"

    def buffer(self):
        """The bytearray the pointer currently names."""
        kind = _ptr_kind(_slot(self, "ptr"))
        if kind == "null":
            return None
        if kind == "inline":
            return _check_inline_buf(self)
        _check_heap_buffer(self.ptr)
        return self.ptr.data

    def content(self):
        """The string's bytes as the binary would expose them."""
        buf = self.buffer()
        if buf is None:
            return b""
        size = _qword("size", _slot(self, "size"))
        if size > len(buf):
            raise ValueError("string size past its buffer")
        return bytes(buf[:size])


def move_assign(dst, src):
    """Move src into dst, following 0x5d49a10 branch for branch."""
    # Both operands are the modelled string objects: a duck
    # type or subclass can spell ptr/size/capacity through
    # properties, answering differently at the arm decision
    # and the copy. Every shape the chosen arm reads is
    # validated before any field is written, so a refused
    # move leaves both strings untouched.
    if type(dst) is not StringObj or type(src) is not StringObj:
        raise ValueError("move operands are not exact StringObjs")
    if dst is src:
        kind = _ptr_kind(_slot(dst, "ptr"))
        if kind == "null":
            buf = _check_inline_buf(dst)
            dst.ptr = "inline"
        elif kind == "inline":
            buf = _check_inline_buf(dst)
        else:
            _check_heap_buffer(dst.ptr)
            buf = dst.ptr.data
        dst.size = 0
        buf[0] = 0
        return None
    # Inline exactly when the pointer names the object's own
    # inline buffer; a null pointer is not inline, so it takes
    # the heap (buffer-exchange) arm like any other non-inline
    # pointer.
    src_kind = _ptr_kind(_slot(src, "ptr"))
    dst_kind = _ptr_kind(_slot(dst, "ptr"))
    if src_kind != "inline":
        # The source is left inline-empty, so its inline buffer
        # is written on this arm and must be the modelled one.
        src_inline = _check_inline_buf(src)
        new_size = _qword("size", _slot(src, "size"))
        new_cap = _qword("capacity", _slot(src, "capacity"))
        if src_kind == "heap":
            # The destination takes the buffer, size and
            # capacity as one triple: a size past the capacity,
            # or a capacity field rewritten away from the
            # allocation, hands over a string whose content
            # reads past its buffer.
            if _check_heap_buffer(src.ptr) != new_cap \
                    or new_size > new_cap:
                raise ValueError(
                    "heap source size/capacity past its buffer")
            if src_inline is src.ptr.data:
                # The source is emptied through its inline
                # buffer after the exchange: when that buffer
                # is the heap allocation being transferred,
                # the emptying NUL lands on the destination's
                # first byte. Each string owns its inline
                # buffer separately from any heap allocation.
                raise ValueError(
                    "source inline buffer aliases its heap buffer")
            if dst_kind == "heap" and dst.ptr is src.ptr:
                # One allocation cannot be both strings' heap
                # buffer: emptying the source would NUL the
                # destination's first byte after the exchange.
                raise ValueError(
                    "source and destination share a heap buffer")
        old_ptr = dst.ptr
        # Capacity is read only when the old buffer is heap (it is
        # handed to src); inline/null destinations never read it.
        if dst_kind == "heap":
            old_cap = _qword("capacity", _slot(dst, "capacity"))
            if _check_heap_buffer(old_ptr) != old_cap:
                raise ValueError(
                    "heap destination capacity past its buffer")
            old_buf = old_ptr.data
            if src_kind == "heap" and old_buf is src.ptr.data:
                # Distinct HeapBuffer objects sharing one data
                # bytearray are still one allocation: handing
                # the old buffer to the source and NULing its
                # first byte would NUL the destination's.
                raise ValueError(
                    "source and destination share heap data")
            if src_inline is old_buf:
                raise ValueError(
                    "source inline buffer aliases destination buffer")
        else:
            old_cap = None
            old_buf = None
        new_buf = src.ptr
        dst.ptr = new_buf
        dst.size = new_size
        dst.capacity = new_cap
        if dst_kind != "heap":
            src.ptr = "inline"
            src.capacity = None
            src.size = 0
            src_inline[0] = 0
        else:
            src.ptr = old_ptr
            src.capacity = old_cap
            src.size = 0
            old_buf[0] = 0
        return None
    # Inline source: copy into the destination's own buffer.
    src_inline = _check_inline_buf(src)
    size = _qword("size", _slot(src, "size"))
    # An inline source holds at most 15 bytes: a larger size
    # would copy a short slice into the destination, shrinking
    # its buffer through the slice store, then write the NUL
    # past the shrunken end.
    if size > INLINE_CAPACITY:
        raise ValueError("inline source size past the inline buffer")
    if dst_kind == "null":
        raise ValueError("null destination pointer on copy path")
    if dst_kind == "inline":
        dst_buf = _check_inline_buf(dst)
        if dst_buf is src_inline:
            # Each string owns its inline buffer: emptying the
            # source would NUL the destination's first byte.
            raise ValueError(
                "source and destination share an inline buffer")
    else:
        _check_heap_buffer(dst.ptr)
        dst_buf = dst.ptr.data
        if dst_buf is src_inline:
            raise ValueError(
                "source inline buffer aliases destination buffer")
    if size > len(dst_buf) - 1:
        raise ValueError("destination buffer too small for copy")
    dst_buf[:size] = src_inline[:size]
    dst.size = size
    dst_buf[dst.size] = 0
    src.size = 0
    src_inline[0] = 0
    return None
