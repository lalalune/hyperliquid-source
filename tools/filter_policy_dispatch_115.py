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


def _exact_bool(value, name):
    if type(value) is not bool:
        raise ValueError(name + " must be an exact bool")
    return value


def _exact_int(value, name, lo=None, hi=None):
    if type(value) is not int or (lo is not None and value < lo) or \
            (hi is not None and value > hi):
        raise ValueError(name + " must be an exact int in range")
    return value


def _exact_str(value, name):
    if type(value) is not str:
        raise ValueError(name + " must be an exact str")
    return value


def _exact_dict(value, name):
    if type(value) is not dict or \
            any(type(key) is not str for key in value):
        raise ValueError(name + " must be an exact dict of exact str keys")
    return value


def _exact_list(value, name):
    if type(value) is not list:
        raise ValueError(name + " must be an exact list")
    return value


def _field(opts, name, kind):
    _exact_dict(opts, "options")
    value = opts[name]
    if kind == "bool":
        return _exact_bool(value, name)
    if kind == "str":
        return _exact_str(value, name)
    if kind == "u8":
        return _exact_int(value, name, 0, 0xFF)
    if kind == "u32":
        return _exact_int(value, name, 0, 0xFFFFFFFF)
    if kind == "u64":
        return _exact_int(value, name, 0, 0xFFFFFFFFFFFFFFFF)
    if kind == "i32":
        return _exact_int(value, name, -0x80000000, 0x7FFFFFFF)
    if kind == "count":
        return _exact_int(value, name, 0, 0xFFFFFFFFFFFFFFFF)
    if kind == "float":
        if type(value) is float or (type(value) is str and value == "nan"):
            return value
        raise ValueError(name + " must be an exact float")
    if kind == "state":
        if value is None or type(value) is str:
            return value
        raise ValueError(name + " must be None or an exact str")
    if kind == "list_u8":
        _exact_list(value, name)
        for item in value:
            _exact_int(item, name, 0, 0xFF)
        return value
    if kind == "list_int":
        _exact_list(value, name)
        for item in value:
            _exact_int(item, name, 0, 0xFFFFFFFFFFFFFFFF)
        return value
    if kind == "list_str":
        _exact_list(value, name)
        for item in value:
            _exact_str(item, name)
        return value
    if kind == "list_path":
        _exact_list(value, name)
        for item in value:
            _exact_dict(item, name)
            _exact_str(item["path"], name + ".path")
            _exact_int(item["target_size"], name + ".target_size",
                       0, 0xFFFFFFFFFFFFFFFF)
        return value
    if kind == "opts":
        _exact_dict(value, name)
        _exact_int(value["zstd_max_train_bytes"],
                   name + ".zstd_max_train_bytes", 0, 0xFFFFFFFF)
        _exact_bool(value["use_zstd_dict_trainer"],
                    name + ".use_zstd_dict_trainer")
        _exact_int(value["max_dict_bytes"], name + ".max_dict_bytes",
                   0, 0xFFFFFFFF)
        return value
    raise ValueError("unknown field kind " + kind)


def _exact_fail_at(value):
    if value is not None and type(value) is not str:
        raise ValueError("fail_at must be None or an exact str")
    return value


def _exact_elements(elements):
    _exact_list(elements, "elements")
    for _item in elements:
        if type(_item) not in (list, tuple) or len(_item) != 2:
            raise ValueError("element must be an exact pair")
        _exact_str(_item[0], "element")
        _exact_int(_item[1], "mode", 0, 0xFF)
    return elements


def _exact_slot(slot, name):
    _exact_list(slot, name)
    if len(slot) != 1:
        raise ValueError(name + " must hold exactly one value")
    return slot


def status_message(msg1, msg2):
    """The 0x61cf670 message rule: msg1, or msg1 + ': ' + msg2."""
    _exact_str(msg1, "msg1")
    _exact_str(msg2, "msg2")
    if not msg2:
        return msg1
    return msg1 + ": " + msg2


class Status:
    """A rocksdb Status: code byte + optional message (state_ at +0x08)."""

    def __init__(self, code, message=""):
        _exact_int(code, "code", 0, 0xFF)
        _exact_str(message, "message")
        self.code = code
        self.message = message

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
        _exact_int(manager, "manager", 0, 0xFFFFFFFFFFFFFFFF)
        _exact_int(invoker, "invoker", 0, 0xFFFFFFFFFFFFFFFF)
        if type(functor) not in (bytes, bytearray) or len(functor) != 16:
            raise ValueError("functor must be exact 16-byte storage")
        self.functor = bytes(functor)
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

    def __repr__(self):
        return (f"ControlBlock(vtable={self.vtable:#x}, "
                f"counts=({self.use_count},{self.weak_count}), "
                f"object={self.object!r})")


class SharedSlot:
    """A shared_ptr<const FilterPolicy> slot: (object, control) or empty."""

    def __init__(self):
        self.object = None
        self.control = None

    def store(self, obj, control):
        """Store a new pair, releasing the old control block first."""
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
    """The FactoryEntry Matches rule (pinned by PR #3983).

    The query must start with the pattern. With no elements the match is
    exact. Otherwise each element matches in sequence at the current
    position (an element may be absent, ending the match there); the tail
    after the last matched element is decided by that element's mode:
    mode 2 (``://test``) requires an empty tail, mode 3 (``:``) requires
    an all-digit non-empty tail.
    """
    _exact_str(pattern, "pattern")
    _exact_elements(elements)
    _exact_str(name, "name")
    if not name.startswith(pattern):
        return False
    rest = name[len(pattern):]
    if not elements:
        return rest == ""
    pos = 0
    last_mode = None
    for elem, mode in elements:
        if rest[pos:].startswith(elem):
            pos += len(elem)
            last_mode = mode
        else:
            break
    tail = rest[pos:]
    if last_mode is None:
        return tail == ""
    if last_mode == 2:
        return tail == ""
    if last_mode == 3:
        return tail != "" and tail.isdigit()
    return False


class FactoryEntry:
    """One registered factory: a PatternEntry + a std::function record.

    Layout (0x30 bytes, RegisterEncryptionBuiltins packet): +0x00 vtable,
    +0x08 PatternEntry*, +0x10 functor, +0x20 manager, +0x28 invoker.
    Vtable slot 2 forwards Matches to the PatternEntry; slot 3 forwards
    the accessor.
    """

    def __init__(self, pattern, elements, invoker, manager):
        _exact_str(pattern, "pattern")
        _exact_elements(elements)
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
        _exact_str(name, "name")
        self.name = name
        self.entries = {}  # type name -> [FactoryEntry]

    def map_get(self, type_name):
        _exact_str(type_name, "type_name")
        _exact_dict(self.entries, "entries")
        candidates = self.entries.get(type_name)
        if candidates is not None:
            _exact_list(candidates, "candidates")
            for _candidate in candidates:
                if type(_candidate) is not FactoryEntry:
                    raise ValueError("candidates must hold exact FactoryEntry")
        return candidates


class ObjectRegistry:
    """An ObjectRegistry: libraries vector, parent pointer (+0x60), mutex.

    The fresh per-ConfigOptions registry built by 0x61f9400 starts with an
    empty libraries vector and its parent set to the global default
    registry returned by the getter 0x61f92b0.
    """

    def __init__(self, parent=None):
        if parent is not None and type(parent) is not ObjectRegistry:
            raise ValueError("parent must be an exact ObjectRegistry")
        self.libraries = []  # vector of ObjectLibrary, +0x00/+0x08
        self.parent = parent  # +0x60

    def add_library(self, library):
        if type(library) is not ObjectLibrary:
            raise ValueError("library must be an exact ObjectLibrary")
        _exact_list(self.libraries, "libraries")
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
    Matches(name) holds wins. On exhaustion recurses into the parent
    registry (+0x60); with no parent the out record is zeroed (None).
    """
    _exact_str(name, "name")
    _exact_str(type_name, "type_name")
    reg = registry
    while reg is not None:
        if type(reg) is not ObjectRegistry:
            raise ValueError("registry must be an exact ObjectRegistry")
        _exact_list(reg.libraries, "libraries")
        for _lib in reg.libraries:
            if type(_lib) is not ObjectLibrary:
                raise ValueError("libraries must hold exact ObjectLibrary")
        for lib in reversed(reg.libraries):
            candidates = lib.map_get(type_name)
            if not candidates:
                continue
            for candidate in candidates:
                if candidate.matches(name):
                    return candidate.record.clone()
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
    if type(out_slot) is not SharedSlot:
        raise ValueError("out_slot must be an exact SharedSlot")
    record = lookup(registry, name, type_name)
    if record is None:
        return (Status(K_NOT_SUPPORTED,
                       status_message("Could not load " + type_name, name)),
                out_slot)
    raw_slot = [None]
    message_slot = [None]
    if type(invokers) is not dict or any(type(_key) is not int for _key in invokers):
        raise ValueError("invokers must key exact int addresses")
    raw = invokers[record.invoker](record, name, raw_slot, message_slot)
    if raw is None:
        # 0x6136e50: the factory's string arg decides the message. Empty
        # (0x88(%rsp) == 0) -> "Could not load FilterPolicy: <name>";
        # filled -> "<factory message>: <name>". Both are built into the
        # 0x30(%rsp) temp and copied into *out by the shared tail.
        if message_slot[0] is not None:
            _exact_str(message_slot[0], "message")
        if message_slot[0] is None:
            message = status_message("Could not load " + type_name, name)
        else:
            message = status_message(message_slot[0], name)
        return Status(K_INVALID_ARGUMENT, message), out_slot
    record.destroy()  # manager op 3 (no-op for these lambdas)
    if raw_slot[0] is None:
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
    _exact_str(name, "name")
    _exact_slot(raw_slot, "raw_slot")
    _exact_slot(message_slot, "message_slot")
    obj = ("FilterPolicy", name)
    raw_slot[0] = obj
    return obj


def null_creator(record, name, raw_slot, message_slot):
    """A creator that fails: returns null without storing anything."""
    _exact_str(name, "name")
    _exact_slot(raw_slot, "raw_slot")
    _exact_slot(message_slot, "message_slot")
    return None


def null_creator_with_message(record, name, raw_slot, message_slot):
    """A creator that fails and fills the string arg with a message."""
    _exact_str(name, "name")
    _exact_slot(raw_slot, "raw_slot")
    _exact_slot(message_slot, "message_slot")
    message_slot[0] = "factory refused the name"
    return None


def unguarded_creator(record, name, raw_slot, message_slot):
    """A creator that returns a raw pointer without storing it in the slot."""
    _exact_str(name, "name")
    _exact_slot(raw_slot, "raw_slot")
    _exact_slot(message_slot, "message_slot")
    return ("OrphanPolicy", name)


DEFAULT_INVOKERS = {
    FIXTURE_INVOKER: policy_creator,
}
