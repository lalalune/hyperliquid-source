"""Model of node #115 routine 0x5d50de0: a four-phase composite
destructor.

The routine takes one argument, the object pointer in rdi, and
destroys its contents in four phases, in order. It never frees the
object itself and never frees any chunk buffer; it only destroys
contents and resets the container state it owns.

Object fields the routine reads (all qwords):

  +0x00  first-chunk element count of the pointer vector (phase 4
         bound addend; zeroed at the end)
  +0x48  first-chunk buffer pointer of the pointer vector
  +0x50  second-chunk begin pointer of the pointer vector
  +0x58  second-chunk end pointer of the pointer vector
         (reset to the +0x50 begin pointer at the end)
  +0x68  first-chunk element count of the 0x30-byte element vector
         (phase 1 bound addend; drained to zero by phase 2)
  +0x1f0 first-chunk buffer pointer of the element vector
  +0x1f8 second-chunk begin pointer of the element vector
  +0x200 second-chunk end pointer of the element vector
         (reset to the +0x1f8 begin pointer at the end)

The four phases:

  1. Virtual-call walk over the element vector. The iteration
     count is (second-chunk byte size / 0x30) + the +0x68 count.
     Element i comes from the first chunk when i <= 7 and from
     the second chunk at index i - 8 otherwise. Each element is
     0x30 bytes: a string at +0x00 (pointer +0x00, size +0x08
     never read, capacity-or-inline-buffer +0x10), 8 unread
     bytes at +0x20, and a pointer at +0x28 to a struct whose
     +0x140/+0x148 delimit a 0x10-stride list. For each list
     entry, in order, the entry's first qword is its object
     pointer; the function pointer at vtable slot +0x100 is
     loaded, and when it differs from the sentinel 0x5d48450 it
     is called with (entry object, element address). Sentinel
     entries are skipped, not called.
  2. First-chunk string disposal, backwards. The +0x68 count is
     decremented to zero, one element at a time from the last to
     the first; each element's string is freed with operator
     delete (entry 0x63f0d80) with size capacity + 1 when its
     pointer differs from its own +0x10 slot address (heap
     string); a pointer equal to that slot address is an inline
     (SSO) string and nothing is freed.
  3. Second-chunk string disposal, forwards. Each second-chunk
     element's string is freed the same way (heap only, size
     capacity + 1), in order; then the +0x200 end pointer is
     reset to the +0x1f8 begin pointer.
  4. Pointer-vector teardown. The iteration count is
     (second-chunk byte size / 8) + the qword at +0x00. Pointer
     i comes from the first chunk when i <= 7 and from the
     second chunk at index i - 8 otherwise. Each non-null
     pointer is destroyed by the callee at 0x5d8d820 and then
     freed with operator delete with size 0x290. Finally the
     +0x00 qword is zeroed (when non-zero) and the +0x58 end
     pointer is reset to the +0x50 begin pointer (when they
     differ).

The callees' internals are not modelled: the binary pins only
that they are invoked, with these arguments, in this order.
The model is event-based: elements and pointers are tokens
(strings), and destroy_composite returns the ordered event list
plus the resulting container state. The object fields the
routine resets are reported as reset events, not silently
applied to the inputs.
"""

SENTINEL_SLOT = 0x5D48450
DELETE_ENTRY = 0x63F0D80
DESTROY_CALLEE = 0x5D8D820
POINTER_DELETE_SIZE = 0x290
ELEMENT_SIZE = 0x30
FIRST_CHUNK_SLOTS = 8

MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _is_null_qword(value):
    """Null test for a pointer-vector slot qword: phase 4 skips on
    `test %rbp,%rbp` / `je` at 0x5d50f8c/0x5d50f8f for any zero qword.
    """
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact_name(name, label):
    if type(name) is not str or not name:
        raise DestructorError("%s name must be a non-empty string" % label)
    return name


def _snapshot_chunk(value, label):
    """Snapshot an exact list/tuple chunk; aliases are not chunks.

    A dict would alias to its keys, a generator would be consumed
    (and, for entries, silently dropped by a second list() call),
    and a set has no chunk order, so none of them is accepted.
    """
    if type(value) is not list and type(value) is not tuple:
        raise DestructorError("%s must be an exact list or tuple" % label)
    return list(value)


class DestructorError(ValueError):
    """Raised for inputs the binary could not walk as given."""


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
    # key that is not the documented field. Fields of elements
    # the walk never reads, and unrelated extra keys, stay unread.
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise DestructorError("%s is missing field %s" % (label, name))
    return state[name]


def _check_string(string, label):
    """Validate one (kind, pointer, capacity) string triple."""
    if type(string) is not tuple or len(string) != 3:
        raise DestructorError("%s must be a (kind, pointer, capacity) triple"
                              % label)
    kind, pointer, capacity = string
    if type(kind) is not str or kind not in ("heap", "inline"):
        raise DestructorError("%s kind must be 'heap' or 'inline'" % label)
    if type(pointer) is not str or not pointer:
        raise DestructorError("%s pointer token must be a non-empty string"
                              % label)
    if kind == "heap":
        if type(capacity) is not int:
            raise DestructorError(
                "%s heap capacity must be an exact integer" % label)
    elif capacity is not None:
        raise DestructorError("%s inline string carries no capacity" % label)


def _check_entries(entries, label):
    """Validate one element's 0x10-stride entry list; return a snapshot."""
    if type(entries) is not list and type(entries) is not tuple:
        raise DestructorError("%s entries must be an exact list or tuple"
                              % label)
    snapshot = []
    for entry in entries:
        if type(entry) is not tuple or len(entry) != 2:
            raise DestructorError("%s entry must be (object, slot)" % label)
        obj, slot = entry
        if type(obj) is not str or not obj:
            raise DestructorError("%s object token must be a string" % label)
        if type(slot) is not int:
            raise DestructorError("%s slot must be an exact integer" % label)
        snapshot.append((obj, slot))
    return snapshot


class Element:
    """One 0x30-byte element: a string plus a 0x10-stride list."""

    def __init__(self, name, string, entries=()):
        _exact_name(name, "element")
        _check_string(string, name)
        self.name = name
        self.string = string
        self.entries = _check_entries(entries, name)


class CompositeObject:
    """The object as routine 0x5d50de0 sees it.

    ``elem_first`` / ``elem_second`` are the element vector's
    first- and second-chunk element lists; ``elem_first_count``
    is the +0x68 count (phase 1 bound addend, drained by
    phase 2). ``ptr_first`` / ``ptr_second`` are the pointer
    vector's chunk lists of tokens (or None/zero qword for
    null slots);
    ``ptr_first_count`` is the +0x00 qword (phase 4 bound
    addend, zeroed at the end).
    """

    def __init__(self, name, elem_first=(), elem_second=(),
                 elem_first_count=None, ptr_first=(), ptr_second=(),
                 ptr_first_count=None):
        self.name = _exact_name(name, "object")
        self.elem_first = _snapshot_chunk(elem_first, "elem_first")
        self.elem_second = _snapshot_chunk(elem_second, "elem_second")
        self.ptr_first = _snapshot_chunk(ptr_first, "ptr_first")
        self.ptr_second = _snapshot_chunk(ptr_second, "ptr_second")
        if elem_first_count is None:
            elem_first_count = len(self.elem_first)
        if ptr_first_count is None:
            ptr_first_count = len(self.ptr_first)
        for value, label in ((elem_first_count, "elem_first_count"),
                             (ptr_first_count, "ptr_first_count")):
            if type(value) is not int:
                raise DestructorError(
                    "%s must be an exact integer" % label)
        self.elem_first_count = elem_first_count
        self.ptr_first_count = ptr_first_count
        for token in self.ptr_first + self.ptr_second:
            if not _is_null_qword(token) and (type(token) is not str
                                              or not token):
                raise DestructorError(
                    "pointer token must be a string or None")
        for element in self.elem_first + self.elem_second:
            if type(element) is not Element:
                raise DestructorError("element vector holds Elements")

def _plan_walk(first, second, first_count, label):
    """Plan the walked items in the binary's literal order.

    Item i comes from ``first`` when i <= 7, else from ``second``
    at index i - 8; the walk length is len(second) + first_count.
    Inputs that would read past a provided chunk raise, since
    the binary would read out of bounds there. Bounds are checked
    arithmetically before any item is read, so a huge masked
    count fails fast instead of looping.
    """
    total = (len(second) + first_count) & MASK64
    if total and min(total, FIRST_CHUNK_SLOTS) > len(first):
        raise DestructorError(
            "%s walk past first chunk" % label)
    if total > FIRST_CHUNK_SLOTS and total - FIRST_CHUNK_SLOTS > len(second):
        raise DestructorError(
            "%s walk past second chunk" % label)
    return tuple(first[i] if i <= 7 else second[i - FIRST_CHUNK_SLOTS]
                 for i in range(total))


def destroy_composite(obj):
    """Return the ordered event list for ``obj``'s destruction.

    Events: ("virtual_call", element name, object token) for
    each non-sentinel list entry; ("delete_string", pointer,
    capacity + 1) for each heap string; ("destroy", pointer)
    and ("delete_pointer", pointer, 0x290) per non-null pointer;
    ("reset_elem_count", 0), ("reset_elem_end",),
    ("clear_ptr_count", 0) and ("reset_ptr_end",) for the
    container-state resets. The inputs are left unchanged.

    Every field is read once into a snapshot and every shape the
    walk will read is validated before the first event is
    emitted, so a malformed later phase cannot leave earlier
    phases half-reported. Slots the walk never reads are not
    validated here (the constructors already checked them).
    """
    if type(obj) is not CompositeObject:
        raise TypeError("destroy_composite takes a CompositeObject")
    _exact_name(_field(obj, "name", "object"), "object")
    elem_first = _field(obj, "elem_first", "object")
    elem_second = _field(obj, "elem_second", "object")
    ptr_first = _field(obj, "ptr_first", "object")
    ptr_second = _field(obj, "ptr_second", "object")
    for chunk, label in ((elem_first, "elem_first"),
                         (elem_second, "elem_second"),
                         (ptr_first, "ptr_first"),
                         (ptr_second, "ptr_second")):
        if type(chunk) is not list:
            raise DestructorError("%s must be an exact list" % label)
    elem_first_count = _qword("elem_first_count", _field(obj, "elem_first_count", "object"))
    ptr_first_count = _qword("ptr_first_count", _field(obj, "ptr_first_count", "object"))
    elem_walk = _plan_walk(elem_first, elem_second,
                           elem_first_count, "element vector")
    ptr_walk = _plan_walk(ptr_first, ptr_second,
                          ptr_first_count, "pointer vector")
    if elem_first_count > len(elem_first):
        raise DestructorError(
            "phase 2 count past first chunk")
    # Validate exactly what each phase reads, before any event.
    calls = []
    for element in elem_walk:
        if type(element) is not Element:
            raise DestructorError("element vector holds Elements")
        name = _exact_name(_field(element, "name", "element"), "element")
        for entry_obj, slot in _check_entries(_field(element, "entries", "element"), name):
            if _qword("slot", slot) != SENTINEL_SLOT:
                calls.append(("virtual_call", name, entry_obj))
    phase2 = []
    seen_string_pointers = set()
    for index in range(elem_first_count - 1, -1, -1):
        element = elem_first[index]
        if type(element) is not Element:
            raise DestructorError("element vector holds Elements")
        name = _exact_name(_field(element, "name", "element"), "element")
        string = _field(element, "string", "element")
        _check_string(string, name)
        kind, pointer, capacity = string
        if kind == "heap":
            if pointer in seen_string_pointers:
                raise DestructorError("aliased heap string pointer")
            seen_string_pointers.add(pointer)
            phase2.append(("delete_string", pointer,
                           (_qword("capacity", capacity) + 1) & MASK64))
    phase3 = []
    for element in elem_second:
        if type(element) is not Element:
            raise DestructorError("element vector holds Elements")
        name = _exact_name(_field(element, "name", "element"), "element")
        string = _field(element, "string", "element")
        _check_string(string, name)
        kind, pointer, capacity = string
        if kind == "heap":
            if pointer in seen_string_pointers:
                raise DestructorError("aliased heap string pointer")
            seen_string_pointers.add(pointer)
            phase3.append(("delete_string", pointer,
                           (_qword("capacity", capacity) + 1) & MASK64))
    phase4 = []
    seen_pointers = set()
    for pointer in ptr_walk:
        if _is_null_qword(pointer):
            continue
        if type(pointer) is not str or not pointer:
            raise DestructorError(
                "pointer token must be a string or None")
        # Each slot owns its pointee: the same token twice
        # destroyed and sized-deleted the one object twice, a
        # double delete no destructor run produces (the sibling
        # destructor models already refuse aliased heap fields).
        if pointer in seen_pointers:
            raise DestructorError("aliased pointer token")
        seen_pointers.add(pointer)
        phase4.append(("destroy", pointer))
        phase4.append(("delete_pointer", pointer,
                       POINTER_DELETE_SIZE))
    return (calls + phase2 + [("reset_elem_count", 0)]
            + phase3 + [("reset_elem_end",)]
            + phase4 + [("clear_ptr_count", 0), ("reset_ptr_end",)])
