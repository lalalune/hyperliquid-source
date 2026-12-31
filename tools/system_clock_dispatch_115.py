"""Python model of node #115's SystemClock registry factory dispatch (RE-001).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Models the SystemClock factory dispatch 0x5fd4080 and its name lookup
0x5fd3d00 -- the same template as #4428's BlockCipher dispatch 0x5ff9fe0,
instantiated for the "SystemClock" factory type. Evidence lives in
research/work-items/RE-001-system-clock-dispatch-115/.

Call chain (from the dispatcher 0x5fd46c0, the sole caller of the
dispatch at 0x5fd4aa3):

    dispatcher(out, opts, name, clock_slot)
      -> dispatch(out, registry, name, clock_slot)   [0x5fd4080]
        -> lookup(record, registry, name)             [0x5fd3d00]
        -> factory(record, name, &slot, &string)      [record+0x18]

The registered SystemClock creators are NOT pinned: the only binary lead
is the registrar 0x5fd20d0, which builds "TimeEmulatedSystemClock" and
"SystemClock" and calls the register helper 0x5fd1da0. The test fixture
below uses an exact-match "TimeEmulatedSystemClock" creator to exercise
the dispatch; it is a fixture, not a pinned creator.
"""


def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



if __package__:
    from .registry_create_115 import PatternEntry
else:
    from registry_create_115 import PatternEntry

# Status codes (rocksdb Status::Code), as observed at the 0x61cf670 calls.
K_OK = 0
K_NOT_FOUND = 1
K_CORRUPTION = 2
K_NOT_SUPPORTED = 3
K_INVALID_ARGUMENT = 4

# The pinned routines.
DISPATCH = 0x5FD4080       # registry factory dispatch (SystemClock)
LOOKUP = 0x5FD3D00         # name lookup (SystemClock)
DISPATCHER = 0x5FD46C0      # registry dispatcher, sole caller of DISPATCH
WRAPPER = 0x5FD4C30        # dispatcher wrapper, calls DISPATCHER at 0x5fd4c60
MAP_FIND = 0x5FD2980        # map lookup helper (cited, not pinned)
STATUS_CTOR = 0x61CF670     # Status ctor (code, subcode, msg1, msg2, severity)
STATUS_MOVE_ASSIGN = 0x5FCDF70
RELEASE = 0x5D350C0         # shared_ptr control-block release
STR_CTOR = 0x5FCD890        # std::string ctor from a C string
REGISTRAR = 0x5FD20D0       # TimeEmulatedSystemClock registration (cited)
REGISTER_HELPER = 0x5FD1DA0  # registry register helper (cited)
COUNTS_QWORD = 0x100000001  # (use, weak) == (1, 1), literal at 0x459b20

# Map key the lookup queries (0x5fd2980 argument).
TYPE_SYSTEM_CLOCK = "SystemClock"  # 11 chars, SSO

# Error-message literals (all in .rodata, NUL-terminated).
MSG_SHARED_PREFIX = "Cannot make a shared "      # 0x4487c0, 21 chars
MSG_UNGUARDED_SUFFIX = " from unguarded one "    # 0x432138, 20 chars
MSG_LOAD_PREFIX = "Could not load "              # 0x439466, 15 chars

# The non-inplace shared_ptr control block built on the success path.
CTRL_VTABLE = 0x64CDF38
CTRL_TYPEINFO_ADDR = 0x64CDA40
CTRL_TYPEINFO = (
    "St15_Sp_counted_ptrIPN7rocksdb11SystemClockE"
    "LN9__gnu_cxx12_Lock_policyE2EE"
)
CTRL_VTABLE_SLOTS = [0x5FCC690, 0x5FCC800, 0x5FCC750, 0x5FCC810, 0x5FCC770]
CTRL_SIZE = 0x18


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # 0x5fd3eb3 / 0x5fd412a / 0x5fd417a / 0x5fd41cd / 0x5fd41ff test 64-bit pointers against 0.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact(value, name, mask=(1 << 64) - 1):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _text(value, name):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s must be exact text" % name)
    return value


def _bytes(value, name):
    # Exact buffer types only: a bytes/bytearray subclass can
    # override __bytes__ and substitute different functor
    # storage than the buffer it was constructed with.
    if type(value) in (bytes, bytearray):
        return bytes(value)
    if type(value) is memoryview:
        if value.ndim != 1 or not value.c_contiguous:
            # cast("B") flattens a multi-dimensional (or 0-d)
            # C-contiguous view into a 1-D byte string nobody
            # supplied flat; only a contiguous 1-D view spells
            # the buffer (a wide-format 1-D view still measures
            # in underlying bytes).
            raise ValueError("%s must be a contiguous byte buffer" % name)
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


def status_message(msg1, msg2):
    """The 0x61cf670 message rule: msg1, or msg1 + ': ' + msg2."""
    msg1 = _text(msg1, "message")
    msg2 = _text(msg2, "message")
    if not msg2:
        return msg1
    return msg1 + ": " + msg2


class Status:
    """A rocksdb Status: code byte + optional message (state_ at +0x08)."""

    def __init__(self, code, message=""):
        self.code = _exact(code, "status code", 0xFF)
        self.message = _text(message, "status message")

    def __eq__(self, other):
        return (isinstance(other, Status)
                and _exact(self.code, "status code", 0xFF)
                == _exact(other.code, "status code", 0xFF)
                and _text(self.message, "status message")
                == _text(other.message, "status message"))

    def __repr__(self):
        return f"Status({self.code}, {self.message!r})"


class FactoryRecord:
    """The 32-byte factory record cloned out of the registry by 0x5fd3d00.

    +0x00 functor storage (16 bytes, zero for these stateless lambdas),
    +0x10 manager function, +0x18 invoker (the creator lambda's _M_invoke).
    """

    SIZE = 0x20

    def __init__(self, manager, invoker, functor=b"\x00" * 16):
        functor = _bytes(functor, "functor storage")
        if len(functor) != 16:
            raise ValueError("functor storage is 16 bytes")
        self.functor = functor
        self.manager = _exact(manager, "manager")
        self.invoker = _exact(invoker, "invoker")

    def clone(self):
        """Manager op 2 (a no-op here) plus the explicit 16-byte copy of
        the {manager, invoker} pair that 0x5fd3d00 performs."""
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
        return (f"FactoryRecord(manager={_exact(self.manager, 'manager'):#x}, "
                f"invoker={_exact(self.invoker, 'invoker'):#x})")


class ControlBlock:
    """The 0x18-byte non-inplace shared_ptr control block (0x5fd418c).

    +0x00 vtable 0x64cdf38, +0x08 counts (1, 1), +0x10 object pointer.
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


def _release_control(control):
    """One _M_release step (0x5d350c0) on dword counts: (1, 1) zeroes
    both counts, then disposes and destroys; otherwise the use count
    drops, and its last owner disposes, then reloads and drops weak."""
    use = _exact(control.use_count, "use count", 0xFFFFFFFF)
    weak = _exact(control.weak_count, "weak count", 0xFFFFFFFF)
    if (weak << 32) | use == COUNTS_QWORD:
        control.use_count = control.weak_count = 0
        control.disposed = control.destroyed = True
        return
    control.use_count = (use - 1) & 0xFFFFFFFF
    if use == 1:
        control.disposed = True
        weak = _exact(control.weak_count, "weak count", 0xFFFFFFFF)
        control.weak_count = (weak - 1) & 0xFFFFFFFF
        if weak == 1:
            control.destroyed = True


class SharedSlot:
    """A shared_ptr<SystemClock> slot: (object, control block) or empty."""

    def __init__(self):
        self.object = None
        self.control = None

    def store(self, obj, control):
        """Store a new pair and return the old control block, which
        the caller releases afterwards (0x5fd41c3 then 0x5fd41d2)."""
        if _is_null_qword(obj) != _is_null_qword(control):
            raise ValueError("shared slot pair must be both set or empty")
        if not _is_null_qword(control) and not isinstance(control, ControlBlock):
            raise ValueError("control must be a ControlBlock")
        old = self.control
        self.object = obj
        self.control = control
        return old

    def release(self):
        old = self.control
        self.object = None
        self.control = None
        return old


def pattern_matches(pattern, elements, name):
    """The FactoryEntry Matches rule: helper 0x61f8430 for one name.

    With no elements the match is exact (0x61f8580). Otherwise a name
    equal to the pattern matches (0x61f8550), and a longer one must start
    with the pattern and hold every element in turn (0x61f84d6/0x61f84f6,
    matcher 0x61f8280). The last element's mode decides the tail
    (0x61f8598..0x61f8669): 0 any, 1 non-empty, 2 empty, 3 integer
    (optional leading '-'), 4 decimal (optional leading '-').
    """
    pattern = _text(pattern, "pattern")
    name = _text(name, "name")
    elements = [(_text(elem, "pattern element"),
                 _exact(mode, "element mode", 0xFFFFFFFF))
                for elem, mode in elements]
    return PatternEntry(
        pattern,
        sub_patterns=[(mode, text) for text, mode in elements],
        flag=1,
    ).matches(name)


class FactoryEntry:
    """One registered factory: a PatternEntry + a std::function record.

    Layout (0x30 bytes, RegisterEncryptionBuiltins packet): +0x00 vtable,
    +0x08 PatternEntry*, +0x10 functor, +0x20 manager, +0x28 invoker.
    Vtable slot 2 forwards Matches to the PatternEntry; slot 3 forwards
    the accessor.
    """

    def __init__(self, pattern, elements, invoker, manager):
        self.pattern = _text(pattern, "pattern")
        self.elements = [(_text(elem, "pattern element"),
                          _exact(mode, "element mode", 0xFFFFFFFF))
                         for elem, mode in elements]
        self.record = FactoryRecord(manager, invoker)

    def matches(self, name):
        return pattern_matches(self.pattern, self.elements, name)


class ObjectLibrary:
    """One registry library: a mutex plus the type-name -> entries map.

    The map at +0x28 is queried by 0x5fd2980 with the type name
    ("SystemClock").
    """

    def __init__(self, name):
        self.name = _text(name, "library name")
        self.entries = {}  # type name -> [FactoryEntry]

    def map_get(self, type_name):
        return _get_strict(self.entries, _text(type_name, "type name"))


class ObjectRegistry:
    """An ObjectRegistry: libraries vector, parent pointer (+0x60), mutex.

    The fresh per-ConfigOptions registry built by 0x61f9400 starts with an
    empty libraries vector and its parent set to the global default
    registry returned by the getter 0x61f92b0.
    """

    def __init__(self, parent=None):
        if not _is_null_qword(parent) and not isinstance(parent, ObjectRegistry):
            raise ValueError("parent must be an ObjectRegistry or None")
        self.libraries = []  # vector of ObjectLibrary, +0x00/+0x08
        self.parent = parent  # +0x60

    def add_library(self, library):
        if not isinstance(library, ObjectLibrary):
            raise ValueError("library must be an ObjectLibrary")
        self.libraries.append(library)


# Fixture manager/invoker addresses for the test library only. The
# registered SystemClock creators are not pinned; these stand in for the
# TimeEmulatedSystemClock registration lead (0x5fd20d0) to exercise the
# dispatch model. They are NOT binary claims.
FIXTURE_MANAGER = 0x5FD20D0
FIXTURE_INVOKER = 0x5FD20D0


def clock_library():
    """Test-fixture library with one exact-match SystemClock creator.

    Fixture only: the binary pins the 'SystemClock' map key and the
    'TimeEmulatedSystemClock' name in the registrar 0x5fd20d0, not the
    creator routine itself.
    """
    lib = ObjectLibrary("clock")
    lib.entries[TYPE_SYSTEM_CLOCK] = [
        FactoryEntry("TimeEmulatedSystemClock", [], FIXTURE_INVOKER,
                     FIXTURE_MANAGER),
    ]
    return lib


def lookup(registry, name, type_name=TYPE_SYSTEM_CLOCK):
    """0x5fd3d00: resolve `name` to a cloned FactoryRecord, or None.

    Walks the libraries vector backwards under the registry mutex
    (+0x98); per library locks its mutex and queries its map for the type
    name; the first candidate whose Matches(name) holds wins. On
    exhaustion recurses into the parent registry (+0x60); with no parent
    the out record is zeroed (None).
    """
    name = _text(name, "name")
    type_name = _text(type_name, "type name")
    reg = registry
    seen = set()
    while not _is_null_qword(reg):
        if not isinstance(reg, ObjectRegistry) or id(reg) in seen:
            raise ValueError("cyclic or malformed registry chain")
        seen.add(id(reg))
        if type(reg.libraries) is not list:
            raise ValueError("libraries must be the exact vector")
        for lib in reversed(list(reg.libraries)):
            if not isinstance(lib, ObjectLibrary):
                raise ValueError("library must be an ObjectLibrary")
            candidates = lib.map_get(type_name)
            if not candidates:
                continue
            for candidate in list(candidates):
                if not isinstance(candidate, FactoryEntry):
                    raise ValueError("candidate must be a FactoryEntry")
                if candidate.matches(name):
                    record = candidate.record.clone()
                    if (record.manager & MASK64) != 0:
                        return record
                    # 0x5fd3e80..0x5fd3e9a: a null manager ends this
                    # library's scan; the walk takes the next library.
                    break
        reg = reg.parent
    return None


def dispatch(registry, name, out_slot, invokers,
             type_name=TYPE_SYSTEM_CLOCK):
    """0x5fd4080: build the named object into `out_slot`.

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
    # Out slot and invoker table validate before the creator
    # runs, so a malformed dispatch has no creator side effect.
    if not isinstance(out_slot, SharedSlot):
        raise ValueError("out_slot must be a SharedSlot")
    if type(invokers) is not dict:
        raise ValueError("invokers must be the exact invoker map")
    record = lookup(registry, name, type_name)
    if record is None:
        return (Status(K_NOT_SUPPORTED,
                       status_message("Could not load " + type_name, name)),
                out_slot)
    creator = _get_strict(invokers, _exact(record.invoker, "invoker"))
    if not callable(creator):
        raise ValueError("no callable creator for the invoker")
    raw_slot = [None]
    message_slot = [None]
    raw = creator(record, name, raw_slot, message_slot)
    # 0x5fd4153..0x5fd4168: manager op 3 destroys the cloned std::function
    # record on both the raw == NULL error path (via 0x5fd43f0/0x5fd4424
    # -> 0x5fd414b) and the non-null path.
    record.destroy()
    if _is_null_qword(raw):
        # 0x5fd41fa..0x5fd4207: epilogue destroys any raw pointer left in
        # the unique_ptr raw_slot (0x28(%rsp)) before returning the error.
        if not _is_null_qword(raw_slot[0]):
            leftover = raw_slot[0]
            raw_slot[0] = None
            if hasattr(leftover, "destroy") and callable(leftover.destroy):
                leftover.destroy()
        # 0x5fd4340: the factory's string arg decides the message. Empty
        # (0x88(%rsp) == 0) -> "Could not load SystemClock: <name>";
        # filled -> "<factory message>: <name>". Both are built into the
        # 0x30(%rsp) temp and move-assigned into *out by the shared tail.
        if not message_slot[0]:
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
    old = out_slot.store(raw_slot[0], control)
    if not _is_null_qword(old):
        _release_control(old)  # 0x5fd41d2
    return Status(K_OK), out_slot


def clock_creator(record, name, raw_slot, message_slot):
    """Fixture creator: stores the new clock, returns it."""
    obj = ("TimeEmulatedSystemClock", name)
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
    return ("OrphanClock", name)


DEFAULT_INVOKERS = {
    FIXTURE_INVOKER: clock_creator,
}
