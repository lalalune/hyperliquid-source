"""Python model of the node #115 derived-class destructor pair at
0x5d55970 (complete-object destructor) and 0x5d559c0 (deleting
destructor), with the base destructor at 0x5fe70b0 (RE-001 work item).

Object layout (total size 0x48, the deleting destructor's self-free):

  +0x00  vptr (single slot, rewritten as destruction descends)
  +0x08  vector<string> begin (base member)
  +0x10  vector<string> end
  +0x18  vector<string> capacity end
  +0x28  refcounted pointer released at the middle stage (or None)
  +0x38  refcounted pointer released at the derived stage (or None)

Destruction order, identical in both variants:

  1. vptr := derived table (0x64d08a8). Release the +0x38 pointer
     through the shared refcount helper at 0x5d350c0 (null = no-op).
  2. vptr := middle table (0x64cf200). Release the +0x28 pointer
     through the same helper (null = no-op).
  3. Base destructor: vptr := base table (0x64d3430); tear down the
     vector<string> at +0x08/+0x10/+0x18 (below); free the vector
     buffer when its begin is non-null.
  4. Deleting variant only: sized-delete the object itself (0x48).

Vector<string> teardown (base destructor): each element is a 0x30-byte
string (data +0x00, size +0x08, capacity-or-inline-buffer +0x10). A
data pointer equal to the element's own +0x10 address is a short
string and frees nothing; any other data pointer is freed with the
sized delete using capacity + 1 (the heap allocation size including
the terminating NUL). After the elements, the vector buffer is freed
with (begin, capacity end minus begin) when begin is non-null; an
empty but non-null vector still frees its buffer.

Refcount helper (0x5d350c0, modelled by ``Ref``): the pointed-to
object carries its count at +0x08 as one 64-bit field. Releasing
decrements the strong count; when the strong count reaches zero the
managed object is destroyed through its vtable. The packed value
0x100000001 (strong 1, weak 1) takes the same destroy path after
zeroing the field. For the other last-strong cases, 0x5d35070
decrements the weak dword after the destroy callback. Ref.deleted
tracks dispatch to the +0x18 slot separately from destruction.
Whether the decrement is plain or atomic (chosen
by a global flag byte) does not change the observable outcome and is
not modelled.

A vector is a ``(begin_present, elements, buffer_size)`` triple where
``elements`` is a list of ``(is_heap, capacity)`` pairs (capacity
ignored for short strings) and ``buffer_size`` is capacity end minus
begin. A free is recorded as ``("elem", index, size)``,
``("buffer", size)``, ``("self", 0x48)``, or ``("destroy", ref_name)``
for a managed object destroyed by a release. The object, its refs,
the vector triple, the element list and each element pair are read
exactly (no subclass, dict-key or generator aliasing, exact-bool
flags), and the whole object is validated before any stage mutates
it, so a refused destruction destroys nothing.
"""

DERIVED_VPTR = 0x64D08A8
MIDDLE_VPTR = 0x64CF200
BASE_VPTR = 0x64D3430
OBJECT_SIZE = 0x48
SPECIAL_PACKED = 0x100000001
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _null_to_none(value):
    """Treat a zero 64-bit pointer qword (exact int, bool refused) as null.
    0x5d55970/0x5d559c0 test +0x38 and +0x28 with 64-bit test %rdi,%rdi
    (0x5d5598a, 0x5d559a6, 0x5d559da, 0x5d559f6)."""
    if value is None or (type(value) is int and (value & MASK64) == 0):
        return None
    return value


def _exact(name, value, mask):
    """Read a field at native width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not an integer field" % name)
    return value & mask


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
        raise ValueError("%s is missing field %s" % (label, name))
    return state[name]


class Ref:
    """A refcounted object released by the 0x5d350c0 helper."""

    def __init__(self, name, strong, weak=0):
        self.name = name
        self.strong = strong
        self.weak = weak
        self.destroyed = False
        self.deleted = False

    @property
    def packed(self):
        return ((_exact("weak", _field(self, "weak", "ref"), MASK32) << 32)
                | _exact("strong", _field(self, "strong", "ref"), MASK32))

    def release(self, frees):
        """Model the two dword decrements without concurrency."""
        _check_ref(self)
        name = _field(self, "name", "ref")
        # frees is the caller's recording sink, not a native field
        # (the Obj path still requires an exact list in _validate):
        # a list subclass whose append observes the ref is how the
        # destroy-callback-before-weak-decrement order is pinned,
        # so refusing subclasses broke that ordering test.
        if not isinstance(frees, list):
            raise ValueError("frees must be a list")
        packed = self.packed
        if packed & MASK32 == 0:
            # Releasing a ref with no strong count left wrapped
            # the dword to 0xffffffff instead of refusing the
            # over-release.
            raise ValueError("release with zero strong count")
        self.strong = packed & MASK32
        self.weak = packed >> 32
        if packed == SPECIAL_PACKED:
            # 0x5d35117 clears both halves before calling vtable +0x10.
            self.strong = self.weak = 0
            self.destroyed = True
            frees.append(("destroy", name))
            self.deleted = True
            return
        self.strong = (self.strong - 1) & MASK32
        if self.strong == 0:
            self.destroyed = True
            weak_before = self.weak
            frees.append(("destroy", name))
            # 0x5d3507b precedes the +0xc load or lock xadd. The
            # decrement uses the pre-callback weak half, so a sink
            # that mutates the ref while recording cannot invent it.
            self.weak = (weak_before - 1) & MASK32
            if self.weak == 0:
                self.deleted = True


def _check_ref(ref):
    """Validate one ref's readable fields without mutating it."""
    if type(ref) is not Ref:
        raise ValueError("ref field must be a Ref or None")
    name = _field(ref, "name", "ref")
    if type(name) is not str or not name:
        raise ValueError("ref name must be a non-empty string")
    # Reading packed validates both halves at dword width.
    ref.packed
    # destroyed/deleted are only written on the destroy arms, so a
    # deleted, respelled or non-bool flag would otherwise survive a
    # surviving release (or the destroy-but-not-delete arm) as
    # missing/junk state instead of the exact bool Ref tracks.
    for flag in ("destroyed", "deleted"):
        if type(_field(ref, flag, "ref")) is not bool:
            raise ValueError("ref %s must be an exact bool" % flag)


class Obj:
    """The 0x48-byte object torn down by the destructor pair."""

    def __init__(self, vec, ptr28=None, ptr38=None):
        self.vec = vec  # (begin_present, elements, buffer_size)
        self.ptr28 = ptr28
        self.ptr38 = ptr38
        self.vptr = None
        self.frees = []
        self.self_freed = False


def _validate(obj):
    """Validate the whole object and plan the base teardown.

    Nothing is mutated here: a malformed vector or middle ref must
    not leave the derived ref already destroyed. Short-string
    capacities and a null vector's buffer_size stay unread.
    """
    if type(obj) is not Obj:
        raise ValueError("destroy takes an Obj")
    if type(_field(obj, "frees", "object")) is not list:
        raise ValueError("frees must be an exact list")
    refs = []
    for ref in (_field(obj, "ptr38", "object"),
                _field(obj, "ptr28", "object")):
        ref = _null_to_none(ref)
        if ref is not None:
            _check_ref(ref)
            refs.append(ref)
    # Each slot holds one strong reference: the same Ref in both
    # slots is released twice, so a strong count below the number
    # of slots spelling it over-releases -- strong 1 in both slots
    # wrapped to 0xffffffff after destroying the object. Refuse
    # before anything is mutated, as this validation pass exists
    # to do; a legitimately shared ref (strong >= slots) is fine.
    for ref in refs:
        if (ref.packed & MASK32) < refs.count(ref):
            raise ValueError("ref strong count below slot count")
    vec = _field(obj, "vec", "object")
    if type(vec) is not tuple or len(vec) != 3:
        raise ValueError(
            "vec must be an exact (begin_present, elements, "
            "buffer_size) triple")
    begin_present, elements, buffer_size = vec
    if type(begin_present) is not bool:
        raise ValueError("begin_present must be an exact bool")
    if type(elements) is not list:
        raise ValueError("elements must be an exact list")
    elements = list(elements)
    if not begin_present:
        if elements:
            raise ValueError("null vector begin with elements")
        return None
    sizes = []
    for element in elements:
        if type(element) is not tuple or len(element) != 2:
            raise ValueError(
                "element must be an exact (is_heap, capacity) pair")
        is_heap, capacity = element
        if type(is_heap) is not bool:
            raise ValueError("is_heap must be an exact bool")
        sizes.append((_exact("capacity", capacity, MASK64) + 1) & MASK64
                     if is_heap else None)
    return sizes, _exact("buffer_size", buffer_size, MASK64)


def _destroy(obj, deleting):
    plan = _validate(obj)
    frees = _field(obj, "frees", "object")
    ptr38 = _null_to_none(_field(obj, "ptr38", "object"))
    ptr28 = _null_to_none(_field(obj, "ptr28", "object"))
    obj.vptr = DERIVED_VPTR
    if ptr38 is not None:
        ptr38.release(frees)
    obj.vptr = MIDDLE_VPTR
    if ptr28 is not None:
        ptr28.release(frees)
    obj.vptr = BASE_VPTR
    if plan is not None:
        sizes, buffer_size = plan
        for index, size in enumerate(sizes):
            if size is not None:
                frees.append(("elem", index, size))
        frees.append(("buffer", buffer_size))
    if deleting:
        frees.append(("self", OBJECT_SIZE))
        obj.self_freed = True
    return obj


def complete_destroy(obj):
    """The 0x5d55970 variant: stages + base, no self-free."""
    return _destroy(obj, False)


def deleting_destroy(obj):
    """The 0x5d559c0 variant: stages + base + sized self-delete."""
    return _destroy(obj, True)
