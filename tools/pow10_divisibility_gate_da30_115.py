"""Model of node #115 routine 0x593da30: a power-of-ten
divisibility gate over a table-selected element.

The routine takes an out pointer in rdi, an unsigned 64-bit
value in rsi, an unsigned 64-bit index in rdx and a context
pointer in rcx, and answers one question: is the value exactly
divisible by the power of ten that the selected table record's
class byte prescribes? The decision, in order, read from the
whole-function excerpt in the packet:

  1. If index >= the entry count at ctx +0x10, leave through
     the noreturn slot call at 0x64df620 (RELATIVE-resolved to
     0x1680cbf) with rdi = index, rsi = count and rdx = the
     static at 0x6476678. Nothing is written.
  2. Read the element E, the u64 at the index lane of the array
     at ctx +0x08 (32-byte stride; only the first 8 bytes of a
     lane are read). If E >= the bound at ctx +0x28, leave
     through the noreturn slot call at 0x64df830
     (RELATIVE-resolved to 0x1680c10) with rdi = the static at
     0x64768d8. Nothing is written.
  3. Read the class byte T at record E of the table at
     ctx +0x20: offset E * 0x158 + 0x48 (only that one byte of
     the 0x158-byte record is read). If T >= 9, write the tag
     word 0x6a at (out) and return; the payload qword at
     (out) +8 is not written.
  4. If T is in 0..8, the divisor is 10^(8 - T). The routine
     builds it with a multiply ladder (x10 for bit 0 of 8 - T,
     x100 for bit 1, x10000 for bit 2, x10^8 for the T == 0
     remainder arm) and tests value mod divisor with a 32-bit
     div when (value | divisor) fits in 32 bits, else a 64-bit
     div; both compute the exact quotient and remainder. If the
     remainder is 0, write the tag word 0x1a2 at (out) and the
     quotient at (out) +8. Otherwise write 0x6a at (out) and
     leave (out) +8 untouched.

On both return paths rax = rdi. The routine writes nothing
besides the tag word and, on the divisible path, the payload
qword -- in particular never the out bytes +0x02..+0x08 or any
byte past +0x10. It has no direct calls and no tail jumps; the
two slot calls above are its only transfers out, and both are
on failed checks.

Native-width reads: value (rsi) and index (rdx) are u64
registers, count/bound/elements are u64 fields, and the class
byte is one byte, so raw inputs are read modulo 2**64 (the
class byte modulo 256) -- bits above those widths never
participate, e.g. a raw index of 2**64 is index 0 and a raw
value of 2**64 + 10 is the value 10.

The two noreturn exits are modelled as the IndexPanic and
BoundPanic exceptions below: the model raises instead of
writing, which is the observable difference the callers see.
What the callees behind the slots do is not modelled.
"""

import struct
from collections import namedtuple

COUNT_OFFSET = 0x10
ARRAY_OFFSET = 0x08
BOUND_OFFSET = 0x28
RECORDS_OFFSET = 0x20

ELEMENT_STRIDE = 32
RECORD_STRIDE = 0x158
CLASS_BYTE_OFFSET = 0x48

TAG_DIVISIBLE = 0x1A2
TAG_NOT_DIVISIBLE = 0x6A

U64_MAX = 2 ** 64 - 1

GateOutcome = namedtuple("GateOutcome", ["tag", "quotient"])


class IndexPanic(Exception):
    """Model of the index-check exit (slot 0x64df620).

    Carries the argument registers the routine sets on that
    path: index, count, and the static address 0x6476678."""


class BoundPanic(Exception):
    """Model of the bound-check exit (slot 0x64df830).

    The routine sets only rdi on that path, to the static
    address 0x64768d8."""


def _u64(value, label):
    """Read a raw input at native u64 width (modulo 2**64)."""
    # Exact ints only: an int subclass can lie through an
    # overridden __and__ about the qword the register holds
    # (e.g. masking a wide value to a different in-width one),
    # and bool/float spellings never alias a u64 operand.
    if type(value) is not int:
        raise ValueError("%s must be an unsigned 64-bit integer" % label)
    return value & U64_MAX


class GateContext:
    """The context as the routine sees it.

    ``count`` is the u64 at ctx +0x10. ``elements`` is the
    array at ctx +0x08 reduced to the only lane content the
    routine reads: elements[i] is the u64 at array + i * 32.
    ``bound`` is the u64 at ctx +0x28. ``record_area`` is the
    byte string of the record table at ctx +0x20; the class
    byte for element E is read at E * 0x158 + 0x48, and no
    other byte of the table is read.
    """

    def __init__(self, count, elements, bound, record_area):
        count = _u64(count, "count")
        bound = _u64(bound, "bound")
        if type(elements) not in (list, tuple):
            raise TypeError("elements must be a list or tuple of u64")
        if count > len(elements):
            raise ValueError("count exceeds supplied elements")
        elements = [_u64(element, "element") for element in elements]
        if type(record_area) not in (bytes, bytearray):
            raise TypeError("record_area must be bytes")
        self.count = count
        self.elements = list(elements)
        self.bound = bound
        self.record_area = bytes(record_area)


def divisor_for(class_byte):
    """The divisor the class byte prescribes, or None.

    T in 0..8 selects 10^(8 - T); T >= 9 selects no divisor and
    the routine takes the immediate 0x6a path.
    """
    # One byte at record +0x48: only its low 8 bits participate.
    class_byte = _u64(class_byte, "class byte") & 0xFF
    if class_byte >= 9:
        return None
    return 10 ** (8 - class_byte)


def pow10_divisibility_gate(out, value, index, context):
    """Run the gate and write the result into ``out``.

    ``out`` is a bytearray of at least 16 bytes acting as the
    out slot: the tag word is written at out +0 and, on the
    divisible path only, the quotient at out +8; no other byte
    is touched. Returns a GateOutcome(tag, quotient) with
    quotient None on the 0x6a paths. Raises IndexPanic when
    index >= context.count and BoundPanic when the selected
    element is >= context.bound; on both raises nothing is
    written to ``out``.
    """
    if type(out) is not bytearray:
        raise TypeError("out must be a bytearray")
    if len(out) < 16:
        raise ValueError("out must hold at least 16 bytes")
    value = _u64(value, "value")
    index = _u64(index, "index")
    if type(context) is not GateContext:
        raise TypeError("context must be a GateContext")
    # Stride/offset/tags are the routine's pinned encoding: a
    # rebound value read the class byte at the wrong offset or
    # wrote a tag word the routine never writes.
    for _name, _expected in (("RECORD_STRIDE", 0x158),
                             ("CLASS_BYTE_OFFSET", 0x48),
                             ("TAG_DIVISIBLE", 0x1A2),
                             ("TAG_NOT_DIVISIBLE", 0x6A)):
        if type(globals().get(_name)) is not int or \
                globals().get(_name) != _expected:
            raise ValueError("%s constant is not pinned" % _name)
    # Re-read each context field at native width on the arm that
    # reads it: __init__ validated the fields once, but mutation
    # after construction could alias a bool/wide count, element
    # or bound, swap in a dict/str array or record table, shrink
    # elements below count, or delete a field outright. A deleted
    # field refuses only where the routine reads it, so a missing
    # elements/bound/record_area does not pre-empt the IndexPanic
    # exit (nor a missing record_area the BoundPanic exit), which
    # the binary reaches without those loads.
    def _field(name):
        # Only an exact str key is the documented field: a
        # str-subclass key hash-equal to the field name was
        # found by ``name in context.__dict__``, so the gate
        # read a key that is not the documented field. Fields
        # on arms that never read them stay unread.
        state = context.__dict__
        if not any(type(key) is str and key == name
                   for key in state):
            raise ValueError("context is missing field %r" % name)
        return state[name]

    count = _u64(_field("count"), "count")
    if index >= count:
        raise IndexPanic(
            "index %#x >= count %#x (static 0x6476678)"
            % (index, count))
    elements = _field("elements")
    if type(elements) not in (list, tuple):
        raise TypeError("elements must be a list or tuple of u64")
    if count > len(elements):
        raise ValueError("count exceeds supplied elements")
    element = _u64(elements[index], "element")
    bound = _u64(_field("bound"), "bound")
    if element >= bound:
        raise BoundPanic(
            "element %#x >= bound %#x (static 0x64768d8)"
            % (element, bound))
    record_area = _field("record_area")
    if type(record_area) not in (bytes, bytearray):
        raise TypeError("record_area must be bytes")
    offset = element * RECORD_STRIDE + CLASS_BYTE_OFFSET
    if offset >= len(record_area):
        # The binary reads the byte from live memory; a short
        # record_area is a model limit, not a binary claim.
        raise ValueError("record_area too short for element %#x" % element)
    class_byte = record_area[offset]
    divisor = divisor_for(class_byte)
    if divisor is not None and value % divisor == 0:
        quotient = value // divisor
        struct.pack_into("<Q", out, 8, quotient)
        struct.pack_into("<H", out, 0, TAG_DIVISIBLE)
        return GateOutcome(TAG_DIVISIBLE, quotient)
    struct.pack_into("<H", out, 0, TAG_NOT_DIVISIBLE)
    return GateOutcome(TAG_NOT_DIVISIBLE, None)
