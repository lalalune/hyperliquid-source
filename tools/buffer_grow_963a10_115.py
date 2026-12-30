"""Model of node #115 buffer growth routine 0x5963a10 (RE-001).

The routine is the shared grow step behind the node's byte-buffer
appends: callers whose buffer is full hand it the buffer descriptor
and it computes a new capacity, asks the allocator callee to move
the allocation, and stores the result back. Its own FDE is
0x5963a10..0x5963a9e (142 bytes); it is reached by 15,566 direct
calls in 3,647 caller FDEs and by nothing else (no tail jumps,
no stored pointers, no relocations naming it).

Pinned layout and contract (see
research/work-items/RE-001-buffer-grow-963a10-115/):

- rdi points at the buffer descriptor: +0x00 capacity in elements,
  +0x08 data pointer. The routine reads both and, on success only,
  stores the new data pointer at +0x08 and the new capacity at
  +0x00. The descriptor's +0x10 length field is neither read nor
  written here: the current length arrives as the rsi argument.
- rsi = current length in elements, rdx = additional elements
  requested. rcx is alignment. It becomes r8 for
  the allocator call. r8 on entry is the element width in bytes.
  It drives the minimum and zero check and survives in r9. (At the byte-wise
  JSON writer sites both rcx and r8 are 1.)

Pinned behavior, reproduced exactly:

- If the element size is 0, or length + additional overflows
  64 bits, the routine transfers through GOT slot 0x64df498 to
  the shared failure entry 0x141e264 with edi = 0 and does not
  return. The doubling itself is a bare lea: 2 * capacity wraps
  modulo 2**64 with no check.
- New capacity is max(2 * capacity, length + additional,
  minimum), all comparisons unsigned, where the minimum depends
  only on the element size: 8 for size 1, 4 for sizes 2..0x400,
  1 for sizes 0x401 and up.
- The allocator callee 0x5963650 (FDE 0x5963650..0x5963739) is
  called as alloc(&out, old_capacity, old_data_pointer,
  new_capacity, forwarded_rcx, element_size): the forwarded rcx
  lands in the callee's r8 (alignment) slot and this routine's
  r8 element size in its r9 (element width) slot, matching the
  callee's pinned six-argument contract (see
  tools/alloc_boundary_63650_115.py). It writes a 24-byte result:
  a tag dword at +0x00, a word at +0x08, a word at +0x10. Tag 1
  is the error case: the routine transfers through the same slot
  0x64df498 to 0x141e264 with (rdi, rsi) = (result word +0x08,
  result word +0x10) and does not return; the descriptor keeps
  its old capacity and data pointer. Any other tag is success:
  the +0x08 result word becomes the descriptor's data pointer.
- The routine has no LSDA (its FDE's augmentation length is 0
  and its CIE's augmentation is "zR", with no personality): a
  raise out of the allocator callee runs no cleanup in this
  frame, and the frame holds nothing to clean.

grow accepts a supplied result triple. grow_with_allocator follows
0x5963650 through the actual size guard and allocator selection. The
caller of that function supplies only the leaf allocation result.
See RE-001-node115-reserve-growth for the failure dispatch at 0x141e264.
"""

import inspect
import struct

MASK64 = (1 << 64) - 1

ROUTINE = 0x5963A10
ALLOCATOR_CALLEE = 0x5963650
FAILURE_SLOT = 0x64DF498
FAILURE_ENTRY = 0x141E264

def _exact(value, name, mask=MASK64):
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _field(obj, name):
    # A deleted modelled field crashed raw with AttributeError
    # instead of refusing before the descriptor moves. Only an
    # exact str key in the instance dict is the stored field:
    # getattr also spelled a deleted slot through a class
    # attribute and found a str-subclass dict key through hash
    # equality, so grow() sized/stored a descriptor nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r"
                     % (type(obj).__name__, name))


class GrowthFailure(Exception):
    """The zero first word at 0x141e264 selects capacity overflow."""


class AllocFailure(GrowthFailure):
    """The allocator-error transfer: same entry and slot, with
    (rdi, rsi) = the allocator result's +0x08 / +0x10 words."""

    def __init__(self, word1, word2):
        super().__init__(f"allocator error pair ({word1:#x}, {word2:#x})")
        self.word1 = word1
        self.word2 = word2


def min_capacity(elem_size):
    """The pinned minimum-capacity table, by element size in
    bytes. Only defined for nonzero sizes: size 0 never reaches
    the table (it takes the failure transfer first)."""
    # r8 is a qword argument: only its low 64 bits reach the table.
    elem_size = _exact(elem_size, "element size")
    if elem_size == 0:
        # Size 0 never reaches the table: it takes the failure
        # transfer first, exactly as new_capacity models it. A
        # direct call must not invent the 4 the < 0x401 arm
        # would otherwise return for the masked zero.
        raise GrowthFailure("element size 0")
    if elem_size == 1:
        return 8
    if elem_size < 0x401:
        return 4
    return 1


def new_capacity(capacity, length, additional, elem_size):
    """The pinned capacity arithmetic, in instruction order.

    Raises GrowthFailure for a zero element size and for a
    length + additional sum that carries out of 64 bits. The
    doubling wraps modulo 2**64 (a bare lea, unchecked): a
    capacity of exactly 2**63 doubles to 0 and loses the max to
    the other two terms, while 2**64 - 1 doubles to 2**64 - 2
    and wins it.
    """
    # capacity, length, additional and elem_size arrive as qwords
    # (descriptor +0x00, rsi, rdx, r8): read each at 64-bit width
    # before any test, so e.g. an element size of 2**64 is the
    # zero size that takes the failure transfer.
    capacity = _exact(capacity, "capacity")
    length = _exact(length, "length")
    additional = _exact(additional, "additional")
    elem_size = _exact(elem_size, "element size")
    if elem_size == 0:
        raise GrowthFailure("element size 0")
    needed = length + additional
    if needed > MASK64:
        raise GrowthFailure("length + additional overflow")
    doubled = (2 * capacity) & MASK64
    return max(doubled, needed, min_capacity(elem_size))



class Buffer:
    """The buffer descriptor as this routine sees it: capacity
    (+0x00) and data pointer (+0x08). A length field (+0x10) is
    included only so tests can show the routine leaves it alone:
    the current length is an argument, never read from here."""

    def __init__(self, capacity=0, data_ptr=0, length=0):
        self.capacity = capacity
        self.data_ptr = data_ptr
        self.length = length


def grow(buf, length, additional, forwarded, elem_size, allocator):
    """Grow buf's allocation; return the new capacity.

    allocator(old_capacity, old_data_ptr, new_capacity, forwarded,
    elem_size) returns the callee's result triple (tag, word1,
    word2). The final two arguments are the callee's r8 alignment
    and r9 element width. The descriptor only changes on success.
    Legacy fixed-width test callbacks may omit the last parameter.
    """
    # The descriptor is the modelled Buffer object and the
    # allocator is the callee: a duck/subclass descriptor can
    # spell capacity/data_ptr through properties that answer
    # differently on the read and the store, and a non-callable
    # allocator crashes raw only after the capacity arithmetic.
    # Refuse both before any field is read or written.
    if type(buf) is not Buffer:
        raise ValueError("buf must be an exact Buffer")
    if not callable(allocator):
        raise ValueError("allocator must be callable")
    # Read every qword up front, before new_capacity can fail on
    # e.g. a zero element size: which refusal fires must not depend
    # on which other argument is also malformed.
    _capacity_raw = _field(buf, "capacity")
    _data_raw = _field(buf, "data_ptr")
    capacity = _exact(_capacity_raw, "capacity")
    data_ptr = _exact(_data_raw, "data pointer")
    length = _exact(length, "length")
    additional = _exact(additional, "additional")
    forwarded = _exact(forwarded, "alignment")
    elem_size = _exact(elem_size, "element size")
    cap = new_capacity(capacity, length, additional, elem_size)
    # The callee takes six arguments: forwarded rcx becomes its
    # r8 alignment and this routine's r8 element width.
    args = (capacity, data_ptr, cap, forwarded, elem_size)
    # The original reserve evidence supplies four-argument callbacks.
    # Select their shape before calling so a callback error cannot cause
    # a second allocation attempt.
    try:
        signature = inspect.signature(allocator)
    except (TypeError, ValueError):
        pass  # No Python signature. Use the complete callee contract.
    else:
        try:
            signature.bind(*args)
        except TypeError:
            signature.bind(*args[:-1])
            args = args[:-1]
    try:
        tag, word1, word2 = allocator(*args)
    except BaseException:
        # The descriptor only changes on success: an allocator
        # that rewrote it before raising must not strand the
        # mutated capacity/pointer as the grow outcome.
        buf.capacity = _capacity_raw
        buf.data_ptr = _data_raw
        raise
    # Same rollback for a returned result: restore the snapshot
    # before judging the tag, so every error/refusal arm below
    # leaves the descriptor exactly as it was; the success arm
    # stores the new pointer/capacity over it anyway.
    buf.capacity = _capacity_raw
    buf.data_ptr = _data_raw
    # 0x5963a74 compares the dword at (%rsp) with 1. Only the low
    # 32 bits of the allocator result tag participate. The result
    # words are qwords; validate them before storing anything, so
    # a refused spelling leaves the descriptor unchanged. word2 is
    # read only on the error arm (handle_error's rsi).
    tag = _exact(tag, "result tag", 0xFFFFFFFF)
    word1 = _exact(word1, "result word +0x08")
    if tag == 1:
        # handle_error tests rdi before using rsi. The byte-size guard
        # writes zero to word1 but leaves the old stack data in word2.
        if word1 == 0:
            raise GrowthFailure("capacity overflow")
        raise AllocFailure(word1, _exact(word2, "result word +0x10"))
    # The callee publishes success only for a non-null allocator
    # return (a null return takes tag 1 with the alignment as
    # word1), and this routine's new capacity is at least the
    # minimum 1, so a success word1 of 0 is no allocation the
    # descriptor can hold: storing it would leave capacity over
    # null storage. Refuse before the descriptor moves.
    if word1 == 0:
        raise ValueError("success result word is a null data pointer")
    # The result word is stored to descriptor +0x08 as one qword.
    buf.data_ptr = word1
    buf.capacity = cap
    return cap


def grow_with_allocator(buf, length, additional, align, elem_size, allocate, *, initial=None):
    """Model the reserve call through finish_grow to the allocator leaf.

    allocate(kind, args) supplies a result pointer. initial can seed the
    24-byte result area to test the guard's partial write.
    """
    # The original standalone capacity check loads this file by path.
    from tools.alloc_boundary_63650_115 import alloc_boundary

    def finish(old_cap, old_ptr, count, alignment, width):
        result, _ = alloc_boundary(old_cap, old_ptr, count, alignment,
                                   width, allocate, initial)
        return struct.unpack("<QQQ", result)

    return grow(buf, length, additional, align, elem_size, finish)
