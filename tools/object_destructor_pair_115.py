"""Node #115 destructor pair for the class whose vtable is 0x64cc5d8.

Model of the two whole functions in research/work-items/
RE-001-destructor-pair-115/ (RE-001, #115 function map):

* 0x5f10180 (50 bytes) -- the base destructor: install the class
  vtable, destroy the member at +0x60, delete[] the array at +0x48
  when it is non-null, and return without freeing the object itself.
* 0x5f10d00 (60 bytes) -- the deleting destructor: the same steps,
  then a sized operator delete of the object itself (0x9b0 bytes).

The member destroy at 0x605cc30 (835 bytes, excerpted whole in the
packet) is modelled here as one step, not re-implemented: it installs
its own vtable 0x64d1fb8, destroys the +0x8e8 subobject through
0x605e8a0 when non-null, walks element arrays through the element
destroy 0x60d4f70, and sized-frees its arrays (0x200-byte entries and
8 * count array sizes). Its internals are a separate work item; the
pair's observable order -- member destroy, then array delete, then
(for the deleting form) self delete -- is what this model pins.

Nothing else about the class is claimed: fields other than +0x48 and
+0x60 are trivially destructible as far as these windows show, and the
class's source name is unknown.
"""

import numbers

VPTR = 0x64CC5D8
MEMBER_OFFSET = 0x60
ARRAY_OFFSET = 0x48
OBJECT_SIZE = 0x9B0

BASE_DESTRUCTOR = 0x5F10180
DELETING_DESTRUCTOR = 0x5F10D00
MEMBER_DESTROY = 0x605CC30
MEMBER_VPTR = 0x64D1FB8
MEMBER_SUBOBJECT_OFFSET = 0x8E8
MEMBER_SUBOBJECT_DESTROY = 0x605E8A0
MEMBER_ELEMENT_DESTROY = 0x60D4F70
MASK64 = (1 << 64) - 1


def _field(obj, name):
    # A deleted modelled field crashed raw with AttributeError
    # instead of refusing like every other malformed spelling.
    # Only an exact str key in the exact instance dict is the
    # stored field: getattr also found a str-subclass key
    # hash-equal to array/member, so the +0x48 delete and the
    # +0x60 member token were read from a key nobody stored
    # under the field name.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %s"
                     % (type(obj).__name__, name))


def _is_null_array(value):
    # The +0x48 array slot is a qword pointer: a wide-zero
    # integer spelling is the null that skips delete[].
    # A bool/float/Decimal/Fraction/complex or int-subclass
    # spelling is not that pointer: Decimal(0)/Fraction(0)/0j
    # compare equal to the null qword yet are not None, so they
    # used to read as a live array and run delete[] on a null
    # spelling instead of refusing like 0.0.
    if type(value) is not int and isinstance(value, numbers.Number):
        raise ValueError("array is not a pointer value")
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


class Object:
    """The outer object as the two windows observe it.

    ``array`` is None for a null +0x48 pointer, otherwise an opaque
    token for the heap array. ``member`` is an opaque token for the
    subobject at +0x60. ``vptr`` starts unknown: neither window reads
    it, both overwrite it.
    """

    def __init__(self, array=None, member=None):
        self.vptr = None
        self.array = array
        self.member = member
        self.array_deleted = False
        self.freed = False
        self.freed_size = None


def destroy(obj, events, member_destroy):
    """The 0x5f10180 base destructor, in window order.

    ``events`` collects one tuple per observable step; ``member_destroy``
    is the caller's hook for the 0x605cc30 step (it receives the member
    token and the event list). Returns None, as the window does.
    """
    # Exact Object only, before any field is read: a subclass
    # spelling `array`/`member` through properties could skip
    # the array delete or feed a bogus member token, and one
    # swallowing the vptr/array_deleted stores through no-op
    # setters would report a teardown that never landed.
    if type(obj) is not Object:
        raise ValueError("obj must be an exact Object")
    # VPTR/MEMBER_DESTROY are the native addresses this window
    # installs and calls: rebound, the trace reported a vptr
    # and member destroy the binary never uses; deleted, the
    # stores crashed raw after validation.
    if type(globals().get("VPTR")) is not int or \
            globals().get("VPTR") != 0x64CC5D8 or \
            type(globals().get("MEMBER_DESTROY")) is not int or \
            globals().get("MEMBER_DESTROY") != 0x605CC30:
        raise ValueError("destructor constants are not the native values")
    # Validate the +0x48 slot before the first side effect: a
    # bool array refuses with the object untouched, not after
    # the member is destroyed and the vptr replaced.
    array = _field(obj, "array")
    member = _field(obj, "member")
    null_array = _is_null_array(array)
    if type(events) is not list:
        raise ValueError("events is not an exact list")
    if not callable(member_destroy):
        raise ValueError("member_destroy is not callable")
    obj.vptr = VPTR
    events.append(("member_destroy", MEMBER_DESTROY, MEMBER_OFFSET))
    member_destroy(member, events)
    if not null_array:
        events.append(("delete_array", ARRAY_OFFSET))
        obj.array_deleted = True
        obj.array = None
    return None


def deleting_destroy(obj, events, member_destroy):
    """The 0x5f10d00 deleting destructor, in window order.

    Identical to :func:`destroy`, then a sized operator delete of the
    object itself (0x9b0 bytes). The window calls (not tail-jumps)
    the array delete, so the self delete runs after it in all cases.
    """
    # OBJECT_SIZE is the sized-delete size the binary passes:
    # checked before destroy runs so a rebound size cannot
    # free the wrong size after the member teardown landed.
    if type(globals().get("OBJECT_SIZE")) is not int or \
            globals().get("OBJECT_SIZE") != 0x9B0:
        raise ValueError("object size constant is not 0x9b0")
    destroy(obj, events, member_destroy)
    events.append(("sized_delete_self", OBJECT_SIZE))
    obj.freed = True
    obj.freed_size = OBJECT_SIZE
    return None
