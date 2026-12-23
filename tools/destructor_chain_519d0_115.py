"""Model of node #115 routine 0x5d519d0: a destructor chain for
one composite object.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes one argument, an object pointer in rdi, and
returns nothing (it leaves through a tail jump, so control
returns directly to its caller through the teardown). In
instruction order:

1. Composite destructor: call 0x5d50de0 with the object
   pointer. That routine was mapped separately; here only
   its call and its position first are pinned.
2. Pointer vector, in index order: the total element count
   is the qword at +0x218 plus (the qword at +0x270 minus
   the qword at +0x268) divided by 8. Index i reads the
   i-th qword of the first chunk (the array pointed to by
   the qword at +0x260) while i <= 7, and the (i - 8)-th
   qword of the second chunk (the array starting at the
   qword at +0x268) once i >= 8. Each non-null element
   pointer is destroyed by calling 0x5f10d40 with it, then
   deleted with operator delete and size 0xd20. Null
   elements are skipped. The index rule is literal: the
   switch to the second chunk happens at index 8
   regardless of the +0x218 count, so when the second
   chunk is non-empty but the +0x218 count is not 8, the
   walk visits first-chunk slots for every index below 8
   and second-chunk slots only from index 8 on, which can
   leave second-chunk elements unvisited or walk past the
   second chunk (the model raises on the latter).
3. Post-loop field handling, in order: if the +0x218
   qword is non-zero, zero it; if the +0x270 end differs
   from the +0x268 begin, reset +0x270 to +0x268; if the
   +0x268 begin pointer is non-null, delete that buffer
   with operator delete and size +0x278 minus +0x268.
   The end reset precedes the null check, so a null begin
   with a non-null end still resets the end and returns
   without deleting (in a well-formed vector the loop
   count keeps that shape from arising with a live second
   chunk; the model keeps the two steps separate).
4. Teardown tail jump: with the object pointer restored
   in rdi, tail-jump to the composite teardown 0x5d51010.

The routine never frees the object itself, never writes
the +0x260, +0x268 or +0x278 slots, and never writes any
element slot. The destroy callee 0x5f10d40 and the
destructor callee 0x5d50de0 are opaque here: only their
arguments and positions are pinned.
"""

DESTRUCTOR_CALLEE = 0x5D50DE0
DESTROY_CALLEE = 0x5F10D40
ELEMENT_DELETE_SIZE = 0xD20
TEARDOWN_CALLEE = 0x5D51010
DELETE_CALLEE = 0x63F0D80
FIRST_CHUNK_LIMIT = 8


MASK64 = (1 << 64) - 1

def _pinned(name, expected):
    # DESTRUCTOR_CALLEE 0x5d50de0, DESTROY_CALLEE
    # 0x5f10d40, TEARDOWN_CALLEE 0x5d51010 and
    # DELETE_CALLEE 0x63f0d80 are the callees
    # 0x5d519d0 pins in phase order,
    # ELEMENT_DELETE_SIZE the 0xd20 sized element
    # delete, FIRST_CHUNK_LIMIT the index-8 switch
    # from the +0x260 chunk to the +0x268 chunk
    # (literal, regardless of the +0x218 count),
    # and MASK64 the qword mask the count and the
    # total wrap at: rebound or deleted, another
    # callee/size was spelled, the chunk switch
    # moved to another index (skipping first-chunk
    # elements or walking the second chunk early),
    # or the count wrapped at another width and
    # elements were never destroyed.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('DESTRUCTOR_CALLEE', 97848800)
    _pinned('DESTROY_CALLEE', 99683648)
    _pinned('ELEMENT_DELETE_SIZE', 3360)
    _pinned('TEARDOWN_CALLEE', 97849360)
    _pinned('DELETE_CALLEE', 104795520)
    _pinned('FIRST_CHUNK_LIMIT', 8)
    _pinned('MASK64', 18446744073709551615)




def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _chunk(name, value):
    """Snapshot a chunk exactly: a list/tuple, never an alias.

    A dict would alias to its keys, a string to its characters
    and a set/generator to iteration order; only an exact
    list/tuple spells the modelled qword array.
    """
    if value is None:
        return []
    if type(value) not in (list, tuple):
        raise ValueError("%s is not a list/tuple" % name)
    return list(value)


def _identity(name, value):
    """Read an identity token: None (null) or a non-empty string."""
    if value is None:
        return None
    if type(value) is not str or not value:
        raise ValueError("%s is not an identity" % name)
    return value


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted slot.

    Construction validated the field once, but deleting it after
    construction used to crash the teardown with AttributeError
    instead of the ValueError every other malformed shape gets.
    Only fields on the arm actually read go through here, so a
    deleted unread slot stays unread.
    """
    state = object.__getattribute__(obj, "__dict__")
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # ``name in state`` / ``state[name]``, so the teardown read a
    # key that is not the documented field. Fields on arms that
    # never read them, and unrelated extra keys, stay unread.
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("%s is missing field %r" % (label, name))
    return state[name]


class CompositeObject:
    """The object destroyed by 0x5d519d0, as plain fields."""

    def __init__(self, first_chunk=None, first_count=0,
                 second_chunk=None, second_begin=None,
                 second_end=None, second_cap_size=None):
        # first_chunk: identities of the qwords in the array
        # pointed to by +0x260, in order; first_count is the
        # +0x218 qword. second_chunk: identities of the
        # qwords in the second chunk (begin +0x268), in
        # order; second_begin/second_end are opaque buffer
        # identities (None for a null pointer);
        # second_cap_size is +0x278 minus +0x268 in bytes,
        # used only when second_begin is not None.
        self.first_chunk = _chunk("first_chunk", first_chunk)
        self.first_count = first_count
        self.second_chunk = _chunk("second_chunk", second_chunk)
        self.second_begin = second_begin
        self.second_end = second_end
        self.second_cap_size = second_cap_size


def destroy_chain(obj):
    """Run the four phases on obj and return the event list.

    Events are ("destructor_call",), ("destroy", identity),
    ("delete", identity, size), ("zero", field),
    ("reset", field) and ("tail",) tuples, in binary order.
    A null object raises, matching the binary calling
    0x5d50de0 with rdi immediately and with no null check;
    an index walk that runs past
    a modelled chunk, likewise raises instead of inventing
    a layout."""
    _pinned_constants()
    if obj is None:
        raise ValueError("null object")
    if type(obj) is not CompositeObject:
        raise ValueError("object is not a CompositeObject")
    # Read each field once and validate everything the phases
    # read before the first event or mutation, so a malformed
    # later phase cannot leave a half-torn-down object. Fields
    # a phase never reads stay unread: first_chunk under a zero
    # total, chunk slots past the walk, and second_cap_size
    # under a null begin pointer.
    first_count = _qword("first_count", _field(obj, "first_count", "object"))
    # The second chunk's length is always read: it is the
    # (end - begin) / 8 term of the total, even when no
    # second-chunk slot is visited.
    second_chunk = _chunk("second_chunk", _field(obj, "second_chunk", "object"))
    total = (first_count + len(second_chunk)) & MASK64
    first_needed = min(total, FIRST_CHUNK_LIMIT)
    second_needed = total - FIRST_CHUNK_LIMIT if total > FIRST_CHUNK_LIMIT else 0
    elements = []
    if first_needed:
        first_chunk = _chunk("first_chunk", _field(obj, "first_chunk", "object"))
        if first_needed > len(first_chunk):
            raise ValueError("first-chunk walk past the chunk")
        elements.extend(
            _identity("first_chunk[%d]" % index, first_chunk[index])
            for index in range(first_needed))
    if second_needed > len(second_chunk):
        raise ValueError("second-chunk walk past the chunk")
    elements.extend(
        _identity("second_chunk[%d]" % index, second_chunk[index])
        for index in range(second_needed))
    second_begin = _identity("second_begin", _field(obj, "second_begin", "object"))
    second_end = _identity("second_end", _field(obj, "second_end", "object"))
    second_cap_size = None
    if second_begin is not None:
        second_cap_size = _qword("second_cap_size", _field(obj, "second_cap_size", "object"))
    # Store the count back at qword width now that every phase
    # has validated: a wide-zero spelling (2**64, -2**64) reads
    # as the zero qword above, so phase 3 emits no zeroing
    # event, but the stored field must still end at 0 -- left
    # wide, the torn-down object still reads as a non-empty
    # count to any plain ``first_count == 0`` check.
    obj.first_count = first_count
    events = []
    # Phase 1: composite destructor.
    events.append(("destructor_call",))
    # Phase 2: pointer vector, index order, chunk rule literal.
    for element in elements:
        if element is None:
            continue
        events.append(("destroy", element))
        events.append(("delete", element, ELEMENT_DELETE_SIZE))
    # Phase 3: field handling, in binary order.
    if first_count != 0:
        obj.first_count = 0
        events.append(("zero", "first_count"))
    if second_end != second_begin:
        obj.second_end = second_begin
        events.append(("reset", "second_end"))
    if second_begin is not None:
        events.append(("delete", "second_buffer", second_cap_size))
    # Phase 4: teardown tail jump.
    events.append(("tail",))
    return events
