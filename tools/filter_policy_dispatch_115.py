"""Python model of node #115's FilterPolicy registry factory dispatch (RE-001).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Models the FilterPolicy factory dispatch 0x6136b40 and its name lookup
0x6136650 -- the same template as #4428's BlockCipher dispatch 0x5ff9fe0
and #4453's SystemClock dispatch 0x5fd4080, instantiated for the
"FilterPolicy" factory type. Evidence lives in
research/work-items/RE-001-filter-policy-dispatch-115/.

Call chain (from the dispatcher 0x6137290, the sole caller of the
dispatch at 0x61374a0):

    dispatcher(out, opts, name, policy_slot)
      -> dispatch(out, registry, name, policy_slot)  [0x6136b40]
        -> lookup(record, registry, name)            [0x6136650]
        -> factory(record, name, &slot, &string)     [record+0x18]

Two template differences from the sibling dispatches: the lookup inlines
the unordered_map find (no call to the map-find helper 0x5fd2980), and
the shared tail copies the 16-byte temp Status inline at 0x6136e30
instead of calling the Status move-assign helper 0x5fcdf70.

The registered FilterPolicy creators are NOT pinned: the only binary lead
is the registrar 0x6137fe0, which builds ":false" / ":true"-suffixed
names and calls the register helper 0x5fd1da0. The test fixture below
uses an exact-match "FilterPolicy" creator to exercise the dispatch; it
is a fixture, not a pinned creator.
"""

# Status codes (rocksdb Status::Code), as observed at the 0x61cf670 calls.
K_OK = 0
K_NOT_FOUND = 1
K_CORRUPTION = 2
K_NOT_SUPPORTED = 3
K_INVALID_ARGUMENT = 4

# The pinned routines.
DISPATCH = 0x6136B40       # registry factory dispatch (FilterPolicy)
LOOKUP = 0x6136650         # name lookup (FilterPolicy)
DISPATCHER = 0x6137290      # registry dispatcher, sole caller of DISPATCH
WRAPPER = 0x60DAFB0        # dispatcher wrapper, calls DISPATCHER at 0x60dafe0
STATUS_CTOR = 0x61CF670     # Status ctor (code, subcode, msg1, msg2, severity)
INLINE_TAIL = 0x6136E30    # shared tail: inline 16-byte temp copy (no helper)
RELEASE = 0x5D350C0         # shared_ptr control-block release
STR_CTOR = 0x612F730        # std::string ctor from a C string (this TU's copy)
REGISTRAR = 0x6137FE0       # builtin FilterPolicy registrar (cited)
PER_FACTORY_REGISTRAR = 0x6137810  # per-factory registrar (cited)
REG_INIT = 0x6138A10        # pthread_once init calling REGISTRAR (cited)
REGISTER_HELPER = 0x5FD1DA0  # registry register helper (cited)
COUNTS_QWORD = 0x100000001  # (use, weak) == (1, 1), literal at 0x459b20

# Map key the lookup queries.
TYPE_FILTER_POLICY = "FilterPolicy"  # 12 chars, SSO

# Error-message literals (all in .rodata, NUL-terminated).
MSG_SHARED_PREFIX = "Cannot make a shared "      # 0x4487c0, 21 chars
MSG_UNGUARDED_SUFFIX = " from unguarded one "    # 0x432138, 20 chars
MSG_LOAD_PREFIX = "Could not load "              # 0x439466, 15 chars

# The non-inplace shared_ptr control block built on the success path.
# The pointee is const (IPK...): the out slot is a
# shared_ptr<const rocksdb::FilterPolicy>.
CTRL_VTABLE = 0x64D37F0
CTRL_TYPEINFO_ADDR = 0x64D3758
CTRL_TYPEINFO = (
    "St15_Sp_counted_ptrIPKN7rocksdb12FilterPolicyE"
    "LN9__gnu_cxx12_Lock_policyE2EE"
)
CTRL_VTABLE_SLOTS = [0x60B1DA0, 0x60B1E60, 0x60B1DD0, 0x60B1E70, 0x60B1DF0]
CTRL_SIZE = 0x18


def _exact_text(value, name):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    return value


def status_message(msg1, msg2):
    """The 0x61cf670 message rule: msg1, or msg1 + ': ' + msg2."""
    _exact_text(msg1, "msg1")
    _exact_text(msg2, "msg2")
    if not msg2:
        return msg1
    return msg1 + ": " + msg2


class Status:
    """A rocksdb Status: code byte + optional message (state_ at +0x08)."""

    def __init__(self, code, message=""):
        # The code is the Status code byte: a bool/int-subclass or
        # out-of-byte spelling is not a code the 16-byte Status holds.
        if type(code) is not int or not 0 <= code <= 0xFF:
            raise ValueError("status code must be an exact byte")
        self.code = code
        self.message = _exact_text(message, "status message")

    def __eq__(self, other):
        return (isinstance(other, Status)
                and self.code == other.code
                and self.message == other.message)

    def __repr__(self):
        return f"Status({self.code}, {self.message!r})"


class FactoryRecord:
    """The 32-byte factory record cloned out of the registry by 0x6136650.

    +0x00 functor storage (16 bytes, zero for these stateless lambdas),
    +0x10 manager function, +0x18 invoker (the creator lambda's _M_invoke).
    """

    SIZE = 0x20

    def __init__(self, manager, invoker, functor=b"\x00" * 16):
        # Manager/invoker are qword function pointers and the functor
        # storage is exactly 16 bytes: reject bool/int-subclass and
        # out-of-qword spellings, and non-bytes functor spellings
        # (bytes(16) would otherwise alias 16 zero bytes).
        for name, value in (("manager", manager), ("invoker", invoker)):
            if type(value) is not int or not 0 <= value < 1 << 64:
                raise ValueError("%s must be an exact qword" % name)
        if type(functor) is not bytes or len(functor) != 16:
            raise ValueError("functor must be exact 16-byte storage")
        self.functor = functor
        self.manager = manager
        self.invoker = invoker

    def clone(self):
        """Manager op 2 (a no-op here) plus the explicit 16-byte copy of
        the {manager, invoker} pair that 0x6136650 performs."""
        return FactoryRecord(self.manager, self.invoker, self.functor)

    def destroy(self):
        """Manager op 3 (a no-op for these stateless lambdas)."""
        return None

    def __eq__(self, other):
        return (isinstance(other, FactoryRecord)
                and self.functor == other.functor
                and self.manager == other.manager
                and self.invoker == other.invoker)

    def __repr__(self):
        return (f"FactoryRecord(manager={self.manager:#x}, "
                f"invoker={self.invoker:#x})")


class ControlBlock:
    """The 0x18-byte non-inplace shared_ptr control block (0x6136c66).

    +0x00 vtable 0x64d37f0, +0x08 counts (1, 1), +0x10 object pointer.
    """

    def __init__(self, obj):
        self.vtable = CTRL_VTABLE
        self.use_count = 1
        self.weak_count = 1
        self.object = obj
        self.disposed = False
        self.destroyed = False

    def __repr__(self):
        return (f"ControlBlock(vtable={self.vtable:#x}, "
                f"counts=({self.use_count},{self.weak_count}), "
                f"object={self.object!r})")


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # 0x61367f1 / 0x6136bee / 0x6136c54 / 0x6136ca6 / 0x6136cd8 test 64-bit pointers against 0.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _check_control_counts(control):
    """Validate a control block's counts before a release mutates it."""
    for name in ("use_count", "weak_count"):
        value = getattr(control, name, None)
        if type(value) is not int or value < 0:
            raise ValueError("control %s is not a live count: %r"
                             % (name, value))
    use = control.use_count & 0xFFFFFFFF
    weak = control.weak_count & 0xFFFFFFFF
    if use == 0:
        raise ValueError("control block has no use reference to release")
    if use == 1 and weak == 0:
        raise ValueError("control block has no weak reference to release")


def _release_control(control):
    """One _M_release step (0x5d350c0): (1, 1) fast path, else 32-bit
    dword decrement, dispose, and post-dispose weak_count reload."""
    _check_control_counts(control)
    use = control.use_count & 0xFFFFFFFF
    weak = control.weak_count & 0xFFFFFFFF
    # Fast path (0x5d350c0 / COUNTS_QWORD == 0x100000001): packed (1, 1)
    # zeroes both 32-bit counts in one 64-bit store before _M_dispose.
    if ((weak << 32) | use) == COUNTS_QWORD:
        control.use_count = 0
        control.weak_count = 0
        control.disposed = True
        on_dispose = getattr(control, "on_dispose", None)
        try:
            if on_dispose is not None:
                on_dispose(control)
        finally:
            # A raising dispose hook must not strand the block
            # disposed-but-not-destroyed: the counts are already
            # zero, so no later release can finish the job (the
            # count check refuses use == 0).
            control.destroyed = True
        return
    control.use_count = (use - 1) & 0xFFFFFFFF
    if use == 1:
        control.disposed = True
        on_dispose = getattr(control, "on_dispose", None)
        try:
            if on_dispose is not None:
                on_dispose(control)
        finally:
            # Reload 32-bit weak_count (+0x0c) after _M_dispose
            # before decrement, even when the dispose hook raised:
            # use_count is already 0, so skipping the weak
            # decrement here would leak the control block with no
            # release able to retry it.
            post_weak = control.weak_count & 0xFFFFFFFF
            if post_weak == 0:
                control.destroyed = True
            else:
                control.weak_count = (post_weak - 1) & 0xFFFFFFFF
                if post_weak == 1:
                    control.destroyed = True


class SharedSlot:
    """A shared_ptr<const FilterPolicy> slot: (object, control) or empty."""

    def __init__(self):
        self.object = None
        self.control = None

    def store(self, obj, control):
        """Store a new pair, releasing the old control block.

        Replacing the pair drops the slot's reference to the old
        control block (a shared_ptr assignment); storing the same
        control block again keeps its counts, as self-assignment
        does. The old control block is returned for inspection.
        """
        old = self.control
        if not _is_null_qword(old) and old is not control:
            # Refuse a malformed old block before replacing the pair,
            # so the slot still holds its previous policy.
            _check_control_counts(old)
        self.object = obj
        self.control = control
        if not _is_null_qword(old) and old is not control:
            _release_control(old)
        return old

    def release(self):
        """Empty the slot, releasing its control block."""
        old = self.control
        if not _is_null_qword(old):
            _check_control_counts(old)
        self.object = None
        self.control = None
        if not _is_null_qword(old):
            _release_control(old)
        return old


def _numeric_part(data, mode):
    """The byte loops for modes 3 and 4 allow a single leading minus."""
    if data.startswith(b"-"):
        data = data[1:]
    if mode == 4:
        data = data.replace(b".", b"", 1)
    # bytes.isdigit() requires a nonempty run of ASCII digits. A second
    # decimal point (or any other non-digit) therefore fails.
    return data.isdigit()


def _elem_match(pos, name, mode, elem):
    """Match one element at/after ``pos``; return the new pos or -1.

    This is the per-element rule the sibling ObjectLibrary model pins
    for 0x61f8280: the governing mode is the previous element's mode
    (mode 2 for the first element). Mode 2 requires the element at
    ``pos``; modes 0/1 find it anywhere from ``pos + 1``; mode 3
    additionally requires the gap (after an optional '-') to be all
    digits; mode 4 allows at most one '.' in that digit gap.
    """
    # 0x61f82a0..0x61f82cf compares mode as a 32-bit register (%edx/%r13d).
    mode &= 0xFFFFFFFF
    if pos + len(elem) > len(name):
        return -1
    if mode == 2:
        if name[pos:pos + len(elem)] != elem:
            return -1
        return pos + len(elem)
    found = pos + 1 if not elem else name.find(elem, pos + 1)
    if found == -1:
        return -1
    if mode in (3, 4) and not _numeric_part(name[pos:found], mode):
        return -1
    return found + len(elem)


def pattern_matches(pattern, elements, name):
    """The FactoryEntry Matches rule (pinned by PR #3983).

    The query must start with the pattern. With no elements the match is
    exact, and a query equal to the pattern matches when elements are
    present. Otherwise every element must match in sequence, each
    governed by the previous element's mode (see ``_elem_match``), and
    the tail after the last element is decided by that element's mode:
    mode 2 requires an empty tail, mode 3 an optionally-signed digit
    tail, mode 4 an optionally-signed dotted-digit tail, mode 1 any
    non-empty tail, and mode 0 any tail. This is
    the string-matcher rule the sibling ObjectLibrary model pins for
    0x61f8430, with the entry flag set as in this fixture.
    """
    _exact_text(pattern, "pattern")
    _exact_text(name, "name")
    if type(elements) is not list or any(
            type(elem) is not tuple or len(elem) != 2
            or type(elem[0]) is not str or type(elem[1]) is not int
            for elem in elements):
        raise ValueError("elements must be exact (text, mode) pairs")
    # The native std::string lengths and offsets are UTF-8 byte counts
    # (0x61f845c cmp %r8,%rdx compares byte sizes before the element loop).
    pattern_b = pattern.encode("utf-8")
    name_b = name.encode("utf-8")
    if not elements:
        return name_b == pattern_b
    if len(name_b) == len(pattern_b):
        return name_b == pattern_b
    if not name_b.startswith(pattern_b):
        return False
    pos = len(pattern_b)
    mode = 2
    for elem, elem_mode in elements:
        pos = _elem_match(pos, name_b, mode, elem.encode("utf-8"))
        if pos == -1:
            return False
        # 0x61f84f6: mov 0x20(%r12),%edx loads element mode at 32-bit width.
        mode = elem_mode & 0xFFFFFFFF
    if mode == 2:
        return pos == len(name_b)
    # 0x61f85a3..0x61f85b2 refuses overshoot even for mode 0.
    if pos > len(name_b) or (mode != 0 and pos == len(name_b)):
        return False
    if mode in (3, 4):
        return _numeric_part(name_b[pos:], mode)
    return True


class FactoryEntry:
    """One registered factory: a PatternEntry + a std::function record.

    Layout (0x30 bytes, RegisterEncryptionBuiltins packet): +0x00 vtable,
    +0x08 PatternEntry*, +0x10 functor, +0x20 manager, +0x28 invoker.
    Vtable slot 2 forwards Matches to the PatternEntry; slot 3 forwards
    the accessor.
    """

    def __init__(self, pattern, elements, invoker, manager):
        self.pattern = pattern
        self.elements = list(elements)
        self.record = FactoryRecord(manager, invoker)

    def matches(self, name):
        return pattern_matches(self.pattern, self.elements, name)


class ObjectLibrary:
    """One registry library: a mutex plus the type-name -> entries map.

    The map at +0x28 is queried by the lookup 0x6136650 with the type
    name ("FilterPolicy") through an inlined unordered_map find.
    """

    def __init__(self, name):
        self.name = name
        self.entries = {}  # type name -> [FactoryEntry]

    def map_get(self, type_name):
        return self.entries.get(type_name)


class ObjectRegistry:
    """An ObjectRegistry: libraries vector, parent pointer (+0x60), mutex.

    The fresh per-ConfigOptions registry built by 0x61f9400 starts with an
    empty libraries vector and its parent set to the global default
    registry returned by the getter 0x61f92b0.
    """

    def __init__(self, parent=None):
        self.libraries = []  # vector of ObjectLibrary, +0x00/+0x08
        self.parent = parent  # +0x60

    def add_library(self, library):
        self.libraries.append(library)


# Fixture manager/invoker addresses for the test library only. The
# registered FilterPolicy creators are not pinned; these stand in for the
# registrar lead (0x6137fe0) to exercise the dispatch model. They are NOT
# binary claims.
FIXTURE_MANAGER = 0x6137FE0
FIXTURE_INVOKER = 0x6137FE0


def policy_library():
    """Test-fixture library with one exact-match FilterPolicy creator.

    Fixture only: the binary pins the 'FilterPolicy' map key and the
    ':false' / ':true' suffix literals in the registrar 0x6137fe0, not
    the creator routine itself.
    """
    lib = ObjectLibrary("policy")
    lib.entries[TYPE_FILTER_POLICY] = [
        FactoryEntry("FilterPolicy", [], FIXTURE_INVOKER,
                     FIXTURE_MANAGER),
    ]
    return lib


def lookup(registry, name, type_name=TYPE_FILTER_POLICY):
    """0x6136650: resolve `name` to a cloned FactoryRecord, or None.

    Walks the libraries vector backwards under the registry mutex
    (+0x98); per library locks its mutex and queries its map for the type
    name through an inlined unordered_map find (hash path above 0x14
    entries, linear node walk below); the first candidate whose
    Matches(name) holds wins if its manager is non-null, else the walk
    moves on to the next library. On exhaustion recurses into the parent
    registry (+0x60); with no parent the out record is zeroed (None).
    """
    reg = registry
    seen_registries = set()
    while not _is_null_qword(reg):
        # A parent chain that cycles back on itself (reg.parent
        # is reg, or a longer loop) never reaches a null parent,
        # so the walk below would loop forever on a miss instead
        # of returning the zeroed record. Refuse the cycle.
        if id(reg) in seen_registries:
            raise ValueError("registry parent chain cycles")
        seen_registries.add(id(reg))
        for lib in reversed(reg.libraries):
            candidates = lib.map_get(type_name)
            if not candidates:
                continue
            for candidate in candidates:
                if candidate.matches(name):
                    # 0x613678f / 0x61367c5: a null manager is an empty
                    # record, so the walk goes on to the next library
                    # (0x61367d2), not to this library's next entry.
                    if (candidate.record.manager & MASK64) != 0:
                        return candidate.record.clone()
                    break
        reg = reg.parent
    return None


def dispatch(registry, name, out_slot, invokers,
             type_name=TYPE_FILTER_POLICY):
    """0x6136b40: build the named object into `out_slot`.

    `invokers` maps an invoker address to a callable
    ``(record, name, raw_slot, message_slot) -> raw_ptr`` modelling the
    creator lambda: it stores the new raw object pointer at the slot and
    returns it, or returns None on failure (optionally writing an error
    message into `message_slot[0]`, the dispatch's 4th string arg).
    `out_slot` is a SharedSlot; `raw_slot` is a one-element list holding
    the raw pointer the factory stored (None when the factory stored
    nothing).

    Returns (Status, out_slot).
    """
    record = lookup(registry, name, type_name)
    if record is None:
        return (Status(K_NOT_SUPPORTED,
                       status_message("Could not load " + type_name, name)),
                out_slot)
    raw_slot = [None]
    message_slot = [""]
    try:
        raw = invokers[record.invoker](record, name, raw_slot, message_slot)
    except BaseException:
        # A raising creator (or a missing invoker entry) used to
        # skip both cleanups below: the cloned record was never
        # destroyed and a raw pointer already stored in raw_slot
        # leaked. Run the same teardown as the raw == NULL path,
        # then let the creator's exception propagate.
        record.destroy()
        if not _is_null_qword(raw_slot[0]):
            leftover = raw_slot[0]
            raw_slot[0] = None
            if hasattr(leftover, "destroy") and callable(leftover.destroy):
                leftover.destroy()
        raise
    # 0x6136c2d..0x6136c42: manager op 3 destroys the cloned std::function
    # record on both the raw == NULL error path (via 0x6136e50) and success.
    record.destroy()
    if _is_null_qword(raw):
        # 0x6136cd3..0x6136ce4: epilogue destroys any raw pointer left in
        # the unique_ptr raw_slot (0x28(%rsp)) before returning the error.
        if not _is_null_qword(raw_slot[0]):
            leftover = raw_slot[0]
            raw_slot[0] = None
            if hasattr(leftover, "destroy") and callable(leftover.destroy):
                leftover.destroy()
        # 0x6136e50..0x6136e7b: the factory's string arg size (0x88(%rsp))
        # decides the message. Empty (None or "") -> "Could not load
        # FilterPolicy: <name>"; non-empty -> "<factory message>: <name>".
        # Both are built into the 0x30(%rsp) temp and copied into *out by
        # the shared tail.
        if message_slot[0] is None or message_slot[0] == "":
            message = status_message("Could not load " + type_name, name)
        else:
            message = status_message(message_slot[0], name)
        return Status(K_INVALID_ARGUMENT, message), out_slot
    if _is_null_qword(raw_slot[0]):
        return (Status(K_INVALID_ARGUMENT,
                       status_message(
                           "Cannot make a shared " + type_name
                           + " from unguarded one ", name)),
                out_slot)
    control = ControlBlock(raw_slot[0])
    out_slot.store(raw_slot[0], control)
    return Status(K_OK), out_slot


def policy_creator(record, name, raw_slot, message_slot):
    """Fixture creator: stores the new policy, returns it."""
    obj = ("FilterPolicy", name)
    raw_slot[0] = obj
    return obj


def null_creator(record, name, raw_slot, message_slot):
    """A creator that fails: returns null without storing anything."""
    return None


def null_creator_with_message(record, name, raw_slot, message_slot):
    """A creator that fails and fills the string arg with a message."""
    message_slot[0] = "factory refused the name"
    return None


def unguarded_creator(record, name, raw_slot, message_slot):
    """A creator that returns a raw pointer without storing it in the slot."""
    return ("OrphanPolicy", name)


DEFAULT_INVOKERS = {
    FIXTURE_INVOKER: policy_creator,
}
