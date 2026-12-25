"""Python model of the RE-001 rebuild-and-replace routine 0x5d56120 (node #115).

Models only the established semantics from
research/work-items/RE-001-rebuild-replace-56120-115/:
destination pair rebuild, 16-byte zero-store of dest+0x20..+0x2f
(clearing both view and owner), fresh 0x58-byte object construction,
lazy singleton link, install of the (view, owner) pair, and reload of
dest+0x28 for conditional tail-release. Refcount increments follow the guard-byte rule only as
event counts (plain vs locked increment is not observable in the model).
The 0x6099ce0 subobject call is recorded as an event; its inner effect
is unknown and is not modelled.
"""

MASK32 = (1 << 32) - 1
PACKED_SENTINEL = 0x100000001
DERIVED_TABLE = 0x64D08A8
MIDDLE_TABLE = 0x64CF200
OUTER_TABLE = 0x64C9830


class Ref:
    """A refcounted pointer target; owners counts owning references."""

    def __init__(self, name, owners=0):
        if type(name) is not str:
            raise TypeError("name must be an exact str")
        if type(owners) is not int or owners < 0:
            raise ValueError("owners must be an exact non-negative int")
        self.name = name
        self.owners = owners
        self.destroyed = False

    def __repr__(self):
        return f"Ref({self.name!r}, owners={self.owners})"


def _validate_ref(ref, allow_new_object=False):
    """Snapshot a ref's event name, refusing aliased refcount state.

    Returns the name release/incref will record, read before any mutation
    so a bad name/owners pair cannot leave a half-applied count change.
    """
    if type(ref) is Ref:
        if type(ref.name) is not str:
            raise TypeError("ref name must be an exact str")
        name = ref.name
    elif allow_new_object and type(ref) is NewObject:
        name = "installed-object"
    else:
        raise TypeError("ref must be an exact Ref")
    if type(ref.owners) is not int or ref.owners < 0:
        raise ValueError("owners must be an exact non-negative int")
    return name


def _validate_optional_ref(ref, allow_new_object=False):
    return None if ref is None else _validate_ref(ref, allow_new_object)


def _validate_events(events):
    if type(events) is not list:
        raise TypeError("events must be an exact list")


def _validate_pair(pair):
    if type(pair) is not tuple:
        raise TypeError("source pair must be an exact tuple")
    if len(pair) != 2:
        raise ValueError("source pair must have exactly two words")
    _validate_optional_ref(pair[1])
    return pair[0], pair[1]


def incref(ref, events):
    _validate_events(events)
    if ref is not None:
        name = _validate_ref(ref)
        # addl $0x1,0x8(%rax) at 0x5d56151, 0x5d56176 and 0x5d561e5
        # (and the lock addl arms): the count is a wrapping dword.
        ref.owners = (ref.owners + 1) & MASK32
        events.append(("incref", name))


def release(ref, events):
    """Shared release helper 0x5d350c0, simplified: decrement, destroy at zero."""
    _validate_events(events)
    if ref is None:
        return
    name = _validate_ref(ref, allow_new_object=True)
    if ref.owners == 0:
        # Zero owners is the state after the destroying release
        # (or before any incref): releasing again decremented to
        # -1, recorded a release, and never destroyed, leaving an
        # impossible negative count later pairs would absorb.
        # Refuse before any decrement or event.
        raise ValueError("cannot release a zero-owner ref")
    ref.owners -= 1
    events.append(("release", name))
    if ref.owners == 0:
        ref.destroyed = True
        events.append(("destroy", name))


class Dest:
    """Destination struct: pair A, pair B, view, owner."""

    def __init__(self, a0=None, a1=None, b0=None, b1=None, view=None, owner=None):
        _validate_optional_ref(a1)
        _validate_optional_ref(b1)
        _validate_optional_ref(owner, allow_new_object=True)
        self.a0, self.a1 = a0, a1
        self.b0, self.b1 = b0, b1
        self.view, self.owner = view, owner


class SubObject:
    def __init__(self):
        self.table = None
        self.a0 = self.a1 = None


class NewObject:
    def __init__(self):
        self.table = OUTER_TABLE
        self.packed = PACKED_SENTINEL
        self.sub = SubObject()
        self.b0 = self.b1 = None
        self.singleton_link = None
        self.owners = 1  # the destination +0x28 slot's single reference


class Singleton:
    """Lazy singleton accessor 0x5fe2680."""

    def __init__(self):
        self.guard = False
        self.cached = None
        self.builds = 0

    def _validate(self):
        if type(self) is not Singleton:
            raise TypeError("singleton must be an exact Singleton")
        if type(self.guard) is not bool:
            raise TypeError("guard must be an exact bool")
        if type(self.builds) is not int or self.builds < 0:
            raise ValueError("builds must be an exact non-negative int")
        if self.guard and (type(self.cached) is not dict
                           or "first_slot" not in self.cached):
            raise ValueError("guarded singleton must cache its record")

    def get(self, events):
        _validate_events(events)
        self._validate()
        if self.guard:
            return self.cached
        self.builds += 1
        record_a = {"table": 0x64CED00, "packed": PACKED_SENTINEL,
                    "slot_10": 0x64CE930}
        record_b = {"first_slot": "record_a+0x10", "second": record_a}
        self.cached = record_b
        self.guard = True
        events.append(("singleton_build",))
        return self.cached


def init_subobject(sub, dest, events):
    """Initializer 0x5fe7210 (minus the unknown 0x6099ce0 inner effect)."""
    _validate_events(events)
    if type(sub) is not SubObject:
        raise TypeError("sub must be an exact SubObject")
    if type(dest) is not Dest:
        raise TypeError("dest must be an exact Dest")
    a0, a1 = dest.a0, dest.a1
    _validate_optional_ref(a1)
    sub.table = MIDDLE_TABLE
    sub.a0, sub.a1 = a0, a1
    incref(sub.a1, events)
    events.append(("sub_init_string_call",))


def apply(dest, src_a, src_b, singleton, emit):
    """Routine 0x5d56120. src_a / src_b are (first_word, ref_or_None) pairs.

    emit is an event callback; the routine collects its events in order
    and emits them through it.
    """
    # Validate and snapshot every input before mutating dest or any
    # refcount: a malformed src_b, singleton, or emit must not leave
    # pair A installed/increfed (or the old owner released) behind.
    if type(dest) is not Dest:
        raise TypeError("dest must be an exact Dest")
    a0, a1 = _validate_pair(src_a)
    b0, b1 = _validate_pair(src_b)
    if type(singleton) is not Singleton:
        raise TypeError("singleton must be an exact Singleton")
    singleton._validate()
    if not callable(emit):
        raise TypeError("emit must be callable")
    _validate_optional_ref(dest.owner, allow_new_object=True)
    events = []
    dest.a0, dest.a1 = a0, a1
    incref(a1, events)
    dest.b0, dest.b1 = b0, b1
    incref(b1, events)
    # 0x5d5617a..0x5d56183: pxor %xmm0,%xmm0; movups %xmm0,0x20(%rbx) zeroes
    # all 16 bytes across dest+0x20 (view) AND dest+0x28 (owner).
    dest.view = None
    dest.owner = None
    new = NewObject()
    init_subobject(new.sub, dest, events)
    new.sub.table = DERIVED_TABLE
    new.b0, new.b1 = b0, b1
    incref(b1, events)
    new.singleton_link = singleton.get(events)["first_slot"]
    # 0x5d561f1..0x5d56204: reload 0x28(%rbx) AFTER the earlier movups zero-store
    # and install (new+0x10, new); pre-existing dest.owner is already NULL.
    old_owner = dest.owner
    dest.view = new.sub
    dest.owner = new
    if old_owner is not None:
        release(old_owner, events)
    else:
        events.append(("return_no_release",))
    for event in events:
        emit(event)
    return new


def _validate_cleanup(new, dest, events):
    _validate_events(events)
    if type(new) is not NewObject:
        raise TypeError("new must be an exact NewObject")
    if type(new.sub) is not SubObject:
        raise TypeError("new.sub must be an exact SubObject")
    if type(dest) is not Dest:
        raise TypeError("dest must be an exact Dest")
    _validate_optional_ref(new.b1)
    _validate_optional_ref(new.sub.a1)
    _validate_optional_ref(dest.owner, allow_new_object=True)
    _validate_optional_ref(dest.b1)
    _validate_optional_ref(dest.a1)


def _prevalidate_releases(refs):
    """Refuse a cleanup whose releases cannot all complete, before any.

    _validate_cleanup checks each slot's shape, but release() also
    refuses a zero-owner ref: a cleanup naming such a ref after an
    earlier slot had already released (and possibly destroyed) its
    ref stopped halfway -- earlier counts decremented and events
    recorded, the remaining releases, delete and unwind-resume
    never reached. The same ref in several slots (new.b1 is
    dest.b1, new.sub.a1 is dest.a1 in the ordinary full cleanup)
    needs one owner per slot it occupies, so count slots per ref
    and refuse before the first release or event.
    """
    counts = {}
    for ref in refs:
        if ref is None:
            continue
        _validate_ref(ref, allow_new_object=True)
        counts[id(ref)] = counts.get(id(ref), 0) + 1
        if counts[id(ref)] > ref.owners:
            raise ValueError("cannot release a zero-owner ref")


def cleanup_full(new, dest, events):
    """Landing pad at 0x5d5624f + resume path."""
    _validate_cleanup(new, dest, events)
    _prevalidate_releases((new.b1, new.sub.a1, dest.owner, dest.b1, dest.a1))
    release(new.b1, events)
    new.sub.table = MIDDLE_TABLE
    release(new.sub.a1, events)
    events.append(("base_destroy_sub",))
    events.append(("delete_new", 0x58))
    cleanup_resume(dest, events)


def cleanup_delete(new, dest, events):
    """Landing pad at 0x5d56261 + resume path."""
    _validate_cleanup(new, dest, events)
    _prevalidate_releases((dest.owner, dest.b1, dest.a1))
    events.append(("delete_new", 0x58))
    cleanup_resume(dest, events)


def cleanup_resume(dest, events):
    """Landing pad at 0x5d56258 + resume path at 0x5d562ad."""
    _validate_events(events)
    if type(dest) is not Dest:
        raise TypeError("dest must be an exact Dest")
    _validate_optional_ref(dest.owner, allow_new_object=True)
    _validate_optional_ref(dest.b1)
    _validate_optional_ref(dest.a1)
    _prevalidate_releases((dest.owner, dest.b1, dest.a1))
    release(dest.owner, events)
    release(dest.b1, events)
    release(dest.a1, events)
    events.append(("unwind_resume",))
