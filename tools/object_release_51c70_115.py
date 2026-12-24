"""Model of node #115 routine 0x5d51c70: release of one composite object.

The routine takes one argument, the object pointer in rdi, and
performs four phases in order, with no writes to the object itself:

  1. single member at +0x20: if non-null, release it through the
     virtual slot at vtable offset +0x8 (an indirect call).
  2. vector at +0x08 (begin), +0x10 (end), +0x18 (capacity end):
     every non-null element, in order, released the same way
     (virtual slot +0x8); null slots are skipped, not released.
  3. vector buffer: if the begin pointer at +0x08 is non-null,
     operator delete is called on it with size equal to the
     capacity end (+0x18) minus begin, in bytes -- that is,
     capacity_slots * 8 for a pointer vector. If begin is null,
     no delete happens, even if the loop above was empty.
  4. head member at +0x00: if non-null, it is released through
     the same virtual slot +0x8, via a tail jump, so that release
     returns directly to this routine's caller. If null, the
     routine simply returns.

The release targets themselves are not modelled: the binary only
pins that the slot +0x8 function pointer is invoked, with the
member pointer as its argument, not what that function does
internally. The model is event-based: an object holds tokens
(strings) for the head, the single member, and the vector
elements, plus a buffer token and a capacity slot count.
release_object returns the ordered event list and leaves the
object unchanged.
"""

HEAD_OFFSET = 0x00
VECTOR_BEGIN_OFFSET = 0x08
VECTOR_END_OFFSET = 0x10
VECTOR_CAPACITY_OFFSET = 0x18
SINGLE_OFFSET = 0x20
VIRTUAL_RELEASE_SLOT = 0x08
ELEMENT_SIZE = 8
MASK64 = (1 << 64) - 1


def _pinned(name, expected):
    # HEAD_OFFSET, VECTOR_BEGIN_OFFSET, VECTOR_END_OFFSET,
    # VECTOR_CAPACITY_OFFSET and SINGLE_OFFSET are the +0x00 head,
    # +0x08/+0x10/+0x18 vector and +0x20 single slots routine 0x5d51c70
    # reads, VIRTUAL_RELEASE_SLOT the vtable +0x8 release slot,
    # ELEMENT_SIZE the 8-byte pointer slot the buffer delete sizes by,
    # and MASK64 the qword width capacity wraps at: rebound or deleted,
    # another offset, slot or size passed as the recorded release.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('HEAD_OFFSET', 0x0)
    _pinned('VECTOR_BEGIN_OFFSET', 0x8)
    _pinned('VECTOR_END_OFFSET', 0x10)
    _pinned('VECTOR_CAPACITY_OFFSET', 0x18)
    _pinned('SINGLE_OFFSET', 0x20)
    _pinned('VIRTUAL_RELEASE_SLOT', 0x8)
    _pinned('ELEMENT_SIZE', 0x8)
    _pinned('MASK64', 0xffffffffffffffff)

def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    _pinned_constants()
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: plain attribute access crashed raw with
    # AttributeError on a field deleted after construction, and
    # found a str-subclass key hash-equal to the field name, so
    # a head/single/buffer token nobody stored could be
    # released. Refuse like every other malformed spelling.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise TypeError("ReleaseObject is missing field %r" % (name,))


class ReleaseObject:
    """One composite object as the routine sees it.

    ``head`` and ``single`` are tokens (or None for null).
    ``elements`` is the vector contents in order, each a token or
    None for a null slot. ``buffer`` is the vector buffer token,
    or None when the begin pointer is null. ``capacity_slots``
    is the number of pointer slots allocated in the buffer.
    """

    def __init__(self, name, head=None, single=None, elements=(),
                 buffer=None, capacity_slots=0):
        # The vector is a list/tuple of slots: a string would be
        # iterated as one-character tokens, a dict as its keys, and
        # a generator would be consumed by the token check below
        # and then read back empty, silently dropping every slot.
        if type(elements) not in (list, tuple):
            raise TypeError("elements must be a list or tuple of slots")
        # Name and tokens are exact strings: a str subclass whose
        # __eq__ matches anything would make the emitted release
        # events compare equal to releases that never happened.
        if type(name) is not str:
            raise TypeError("object name must be an exact string")
        for token in [head, single] + list(elements):
            if token is not None and type(token) is not str:
                raise TypeError(
                    "member/element token must be an exact string or None")
        if buffer is not None and type(buffer) is not str:
            raise TypeError("buffer token must be an exact string or None")
        capacity_slots = _qword("capacity_slots", capacity_slots)
        elements = list(elements)
        if len(elements) > capacity_slots:
            raise ValueError("vector length exceeds capacity_slots")
        if buffer is None and (elements or capacity_slots):
            raise ValueError("a null begin pointer cannot carry elements"
                             " or capacity (the binary would not iterate"
                             " such a vector)")
        self.name = name
        self.head = head
        self.single = single
        self.elements = elements
        self.buffer = buffer
        self.capacity_slots = capacity_slots


def release_object(obj):
    """Return the ordered release events for ``obj``.

    The object is left unchanged: the routine writes no object
    slot; its only effects are the releases and the buffer delete.
    """
    # The exact record only: a subclass property could feed the
    # release phases slot values that were never stored (and
    # change them between the check and the event).
    _pinned_constants()
    if type(obj) is not ReleaseObject:
        raise TypeError("obj must be the exact ReleaseObject (the binary"
                        " reads +0x20 immediately, so a null object is"
                        " not a defined input)")
    # Slots are public attributes, so re-check every slot shape
    # and invariant at release time, then snapshot: a
    # post-construction assignment (string elements, a non-string
    # buffer/head, length past capacity, elements under a null
    # buffer) must refuse instead of releasing invented slots.
    name = _field(obj, "name")
    head = _field(obj, "head")
    single = _field(obj, "single")
    elements = _field(obj, "elements")
    buffer = _field(obj, "buffer")
    capacity_slots = _qword("capacity_slots",
                            _field(obj, "capacity_slots"))
    if type(elements) not in (list, tuple):
        raise TypeError("elements must be a list or tuple of slots")
    elements = list(elements)
    if type(name) is not str:
        raise TypeError("object name must be an exact string")
    for token in [head, single] + elements:
        if token is not None and type(token) is not str:
            raise TypeError(
                "member/element token must be an exact string or None")
    if buffer is not None and type(buffer) is not str:
        raise TypeError("buffer token must be an exact string or None")
    if len(elements) > capacity_slots:
        raise ValueError("vector length exceeds capacity_slots")
    if buffer is None and (elements or capacity_slots):
        raise ValueError("a null begin pointer cannot carry elements"
                         " or capacity (the binary would not iterate"
                         " such a vector)")
    events = []
    if single is not None:
        events.append(("release", SINGLE_OFFSET, single))
    for token in elements:
        if token is not None:
            events.append(("release", VECTOR_BEGIN_OFFSET, token))
    if buffer is not None:
        events.append(("delete_buffer", buffer,
                       (capacity_slots * ELEMENT_SIZE) & MASK64))
    if head is not None:
        events.append(("release_tail", HEAD_OFFSET, head))
    return events
