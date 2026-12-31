"""Python model of node #115's registry factory dispatch (RE-001).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Models the BlockCipher factory dispatch 0x5ff9fe0 and its name lookup
0x5ff9c60, plus the parallel EncryptionProvider pair 0x5ffb250/0x5ffaeb0.
Evidence lives in research/work-items/RE-001-registry-factory-dispatch-115/.

Call chain (from #4402's dispatcher 0x5ffa710, the sole caller of the
dispatch at 0x5ffa962):

    dispatcher(out, opts, name, cipher_slot)
      -> dispatch(out, registry=opts+0x40, name, cipher_slot)   [0x5ff9fe0]
        -> lookup(record, registry, name)                        [0x5ff9c60]
        -> factory(record, name, &slot, &message)                [record+0x18]

ConfigOptions+0x40 is a std::shared_ptr<ObjectRegistry> (object at +0x40,
control block at +0x48), built by the default init 0x60bb890 through
0x61f9400 (fresh 0xd0-byte registry from the getter 0x61f92b0, PR #4015).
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
DISPATCH = 0x5FF9FE0       # registry factory dispatch (BlockCipher)
LOOKUP = 0x5FF9C60         # name lookup (BlockCipher)
TWIN_DISPATCH = 0x5FFB250  # registry factory dispatch (EncryptionProvider)
TWIN_LOOKUP = 0x5FFAEB0    # name lookup (EncryptionProvider)
DISPATCHER = 0x5FFA710      # registry dispatcher, sole caller of DISPATCH
TWIN_DISPATCHER = 0x5FFBA10  # twin dispatcher, sole caller of TWIN_DISPATCH
MAP_FIND = 0x5FD2980        # map lookup helper (cited, not pinned)
STATUS_CTOR = 0x61CF670     # Status ctor (code, subcode, msg1, msg2, severity)
STATUS_MOVE_ASSIGN = 0x5FEFE90
RELEASE = 0x5D350C0         # shared_ptr control-block release
STR_CTOR = 0x5FF0300        # std::string ctor from a C string
REGISTRY_GETTER = 0x61F92B0  # default-registry getter (PR #4015)
REGISTRY_BUILDER = 0x61F9400  # builds the fresh per-ConfigOptions registry
CONFIG_INIT = 0x60BB890     # ConfigOptions default init (cited, #4402)
COUNTS_QWORD = 0x100000001  # (use, weak) == (1, 1), literal at 0x459b20

# Map keys the two lookups query (0x5fd2980 argument).
TYPE_BLOCK_CIPHER = "BlockCipher"                # 11 chars, SSO
TYPE_ENCRYPTION_PROVIDER = "EncryptionProvider"  # 18 chars, heap-backed

# Error-message literals (all in .rodata, NUL-terminated).
MSG_SHARED_PREFIX = "Cannot make a shared "      # 0x4487c0, 21 chars
MSG_UNGUARDED_SUFFIX = " from unguarded one "    # 0x432138, 20 chars
MSG_LOAD_PREFIX = "Could not load "              # 0x439466, 15 chars

# The non-inplace shared_ptr control block built on the success path.
CTRL_VTABLE = 0x64D0198
CTRL_TYPEINFO_ADDR = 0x64CF850
CTRL_TYPEINFO = (
    "St15_Sp_counted_ptrIPN7rocksdb11BlockCipherE"
    "LN9__gnu_cxx12_Lock_policyE2EE"
)
CTRL_VTABLE_SLOTS = [0x5FEFB50, 0x5FEFCE0, 0x5FEFC20, 0x5FEFCF0, 0x5FEFC40]
CTRL_SIZE = 0x18
# The twin instantiation has its own _Sp_counted_ptr vtable:
# 0x5ffb388 lea 0x64d01c0, 0x5ffb396 add $0x10, 0x5ffb39a store.
TWIN_CTRL_VTABLE = 0x64D01D0
CTRL_VTABLE_BY_TYPE = {
    TYPE_BLOCK_CIPHER: CTRL_VTABLE,              # 0x5ffa131..0x5ffa143
    TYPE_ENCRYPTION_PROVIDER: TWIN_CTRL_VTABLE,  # 0x5ffb388..0x5ffb39a
}

# std::function manager ops, as observed in 0x5fefa50/0x5fefa80/0x5fefab0
# (pinned by the RegisterEncryptionBuiltins packet): op 0 stores the
# typeinfo address, op 1 clones the functor, op 2 and op 3 are no-ops for
# these stateless creator lambdas.
MANAGER_GET_TYPEINFO = 0
MANAGER_CLONE = 1
MANAGER_NOOP_2 = 2
MANAGER_NOOP_3 = 3
MANAGER_TYPEINFO = {
    0x5FEFA50: 0x64CF7B8,  # CTR creator 0x5ff6d60
    0x5FEFA80: 0x64CF7C8,  # 1://test creator 0x5ff6a00
    0x5FEFAB0: 0x64CF7D8,  # ROT13 creator 0x5ff7120 (address from relocs)
}

# The three registered creator lambdas (RegisterEncryptionBuiltins packet).
CREATORS = {
    # name pattern -> (invoker, manager, elements)
    "CTR": (0x5FF6D60, 0x5FEFA50, [("://test", 2)]),
    "1://test": (0x5FF6A00, 0x5FEFA80, []),
    "ROT13": (0x5FF7120, 0x5FEFAB0, [(":", 3)]),
}


def status_message(msg1, msg2):
    """The 0x61cf670 message rule: msg1, or msg1 + ': ' + msg2."""
    if not msg2:
        return msg1
    return msg1 + ": " + msg2

def _field(obj, name):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # ``obj.__dict__[name]``, so the model read a key that is
    # not the documented field. Fields never read on an arm,
    # and unrelated extra keys, stay unread.
    try:
        state = obj.__dict__
        if not any(type(key) is str and key == name
                   for key in state):
            raise KeyError(name)
        return state[name]
    except (KeyError, AttributeError, TypeError):
        raise ValueError("%s is missing field %r"
                                  % (type(obj).__name__, name))


class Status:
    """A rocksdb Status: code byte + optional message (state_ at +0x08)."""

    def __init__(self, code, message=""):
        self.code = code
        self.message = message

    def __eq__(self, other):
        return (isinstance(other, Status)
                and _field(self, "code") == _field(other, "code")
                and _field(self, "message")
                == _field(other, "message"))

    def __repr__(self):
        return f"Status({_field(self, 'code')}, {_field(self, 'message')!r})"


class FactoryRecord:
    """The 32-byte factory record cloned out of the registry by 0x5ff9c60.

    +0x00 functor storage (16 bytes, zero for these stateless lambdas),
    +0x10 manager function, +0x18 invoker (the creator lambda's _M_invoke).
    """

    SIZE = 0x20

    def __init__(self, manager, invoker, functor=b"\x00" * 16):
        self.functor = bytes(functor)
        self.manager = manager
        self.invoker = invoker

    def clone(self):
        """Manager op 2 (a no-op here) plus the explicit 16-byte copy of
        the {manager, invoker} pair that 0x5ff9c60 performs."""
        return FactoryRecord(_field(self, "manager"),
                             _field(self, "invoker"),
                             _field(self, "functor"))

    def destroy(self):
        """Manager op 3 (a no-op for these stateless lambdas)."""
        return None

    def __eq__(self, other):
        return (isinstance(other, FactoryRecord)
                and _field(self, "functor") == _field(other, "functor")
                and _field(self, "manager") == _field(other, "manager")
                and _field(self, "invoker")
                == _field(other, "invoker"))

    def __repr__(self):
        return (f"FactoryRecord(manager={_field(self, 'manager'):#x}, "
                f"invoker={_field(self, 'invoker'):#x})")


def manager_op(manager, dest, src, op):
    """The std::function manager protocol for 0x5fefa50/0x5fefa80/0x5fefab0.

    Returns the typeinfo address for op 0, copies the functor for op 1,
    and does nothing (returns 0) for ops 2 and 3. `dest`/`src` are
    one-element lists standing in for the functor storage cells.
    """
    # The op is a native enum word: a bool/float spelling must
    # not alias clone (True == 1) or typeinfo (0.0 == 0), and an
    # op outside the pinned 0..3 set is not a silent no-op.
    if type(op) is not int or op not in (MANAGER_GET_TYPEINFO,
                                         MANAGER_CLONE,
                                         MANAGER_NOOP_2,
                                         MANAGER_NOOP_3):
        raise ValueError("manager op is not a pinned op: %r" % (op,))
    if op == MANAGER_GET_TYPEINFO:
        # Validate the manager and the destination cell before
        # the store: an unknown manager crashed with KeyError
        # and a tuple/short dest with a raw TypeError/IndexError.
        if type(manager) is not int or manager not in MANAGER_TYPEINFO:
            raise ValueError("unknown manager: %r" % (manager,))
        if type(dest) is not list or len(dest) != 1:
            raise ValueError("dest must be an exact one-element list")
        dest[0] = MANAGER_TYPEINFO[manager]
        return 0
    if op == MANAGER_CLONE:
        if type(dest) is not list or len(dest) != 1:
            raise ValueError("dest must be an exact one-element list")
        if type(src) is not list or len(src) != 1:
            raise ValueError("src must be an exact one-element list")
        dest[0] = src[0]
        return 0
    # Ops 2 and 3 read neither cell and stay no-ops.
    return 0


class ControlBlock:
    """The 0x18-byte non-inplace shared_ptr control block (0x5ffa106).

    +0x00 vtable (0x64d0198 for BlockCipher, 0x64d01d0 for the
    EncryptionProvider twin at 0x5ffb35c), +0x08 counts (1, 1),
    +0x10 object pointer.
    """

    def __init__(self, obj, vtable=CTRL_VTABLE):
        self.vtable = vtable
        self.use_count = 1
        self.weak_count = 1
        self.object = obj
        self.disposed = False
        self.destroyed = False

    def __repr__(self):
        return (f"ControlBlock(vtable={_field(self, 'vtable'):#x}, "
                f"counts=({_field(self, 'use_count')},"
                f"{_field(self, 'weak_count')}), "
                f"object={_field(self, 'object')!r})")


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # 0x5ff9e0f / 0x5ffa08e / 0x5ffa0f4 / 0x5ffa146 / 0x5ffa178 test 64-bit pointers against 0.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _check_control_counts(control):
    """Validate a control block's counts before a release mutates it."""
    for name in ("use_count", "weak_count"):
        value = _field(control, name)
        if type(value) is not int or value < 0:
            raise ValueError("control %s is not a live count: %r"
                             % (name, value))
    use = _field(control, "use_count") & 0xFFFFFFFF
    weak = _field(control, "weak_count") & 0xFFFFFFFF
    if use == 0:
        raise ValueError("control block has no use reference to release")
    if use == 1 and weak == 0:
        raise ValueError("control block has no weak reference to release")


def _release_control(control):
    """One _M_release step (0x5d350c0): (1, 1) fast path, else 32-bit
    dword decrement, dispose, and post-dispose weak_count reload."""
    _check_control_counts(control)
    use = _field(control, "use_count") & 0xFFFFFFFF
    weak = _field(control, "weak_count") & 0xFFFFFFFF
    if ((weak << 32) | use) == 0x100000001:
        control.use_count = 0
        control.weak_count = 0
        control.disposed = True
        on_dispose = getattr(control, "on_dispose", None)
        if on_dispose is not None:
            on_dispose(control)
        control.destroyed = True
        return
    control.use_count = (use - 1) & 0xFFFFFFFF
    if use == 1:
        control.disposed = True
        on_dispose = getattr(control, "on_dispose", None)
        if on_dispose is not None:
            on_dispose(control)
        post_weak = _field(control, "weak_count") & 0xFFFFFFFF
        control.weak_count = (post_weak - 1) & 0xFFFFFFFF
        if post_weak == 1:
            control.destroyed = True


class SharedSlot:
    """A shared_ptr<BlockCipher> slot: (object, control block) or empty."""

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
        old = _field(self, "control")
        if not _is_null_qword(old) and old is not control:
            # Refuse a malformed old block before replacing the pair,
            # so the slot still holds its previous cipher.
            _check_control_counts(old)
        self.object = obj
        self.control = control
        if not _is_null_qword(old) and old is not control:
            _release_control(old)
        return old

    def release(self):
        """Empty the slot, releasing its control block."""
        old = _field(self, "control")
        if not _is_null_qword(old):
            _check_control_counts(old)
        self.object = None
        self.control = None
        if not _is_null_qword(old):
            _release_control(old)
        return old


def pattern_matches(pattern, elements, name):
    """The FactoryEntry Matches rule: helper 0x61f8430 for one name.

    With no elements the match is exact (0x61f8580). Otherwise a name
    equal to the pattern matches (0x61f8550; these entries are
    registered with the +0x48 flag set), and a longer one must start
    with the pattern and then hold every element in turn: the first
    right after the pattern (mode 2 at 0x61f84d6), each later one
    where the previous element's mode puts it (0x61f84f6, matcher
    0x61f8280). The last element's mode decides the tail
    (0x61f8598..0x61f8669): 0 any, 1 non-empty, 2 empty, 3 an integer
    and 4 a decimal, both with an optional leading '-'.
    """
    # The same helper is modelled for the Statistics registry.
    return PatternEntry(
        pattern,
        sub_patterns=[(mode, text) for text, mode in elements],
    ).matches(name)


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
        return pattern_matches(_field(self, "pattern"),
                               _field(self, "elements"), name)


class ObjectLibrary:
    """One registry library: a mutex plus the type-name -> entries map.

    The map at +0x28 is queried by 0x5fd2980 with the type name
    ("BlockCipher" / "EncryptionProvider").
    """

    def __init__(self, name):
        self.name = name
        self.entries = {}  # type name -> [FactoryEntry]

    def map_get(self, type_name):
        return _get_strict(_field(self, "entries"), type_name)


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
        _field(self, "libraries").append(library)


def encryption_library():
    """The 'encryption' ObjectLibrary as registered by 0x5ff88c0."""
    lib = ObjectLibrary("encryption")
    lib.entries[TYPE_BLOCK_CIPHER] = [
        FactoryEntry("CTR", [("://test", 2)], 0x5FF6D60, 0x5FEFA50),
        FactoryEntry("1://test", [], 0x5FF6A00, 0x5FEFA80),
        FactoryEntry("ROT13", [(":", 3)], 0x5FF7120, 0x5FEFAB0),
    ]
    return lib


def lookup(registry, name, type_name=TYPE_BLOCK_CIPHER):
    """0x5ff9c60: resolve `name` to a cloned FactoryRecord, or None.

    Walks the libraries vector backwards under the registry mutex
    (+0x98); per library locks its mutex and queries its map for the type
    name; the first candidate whose Matches(name) holds wins. If its
    manager is null the record stays empty and the walk goes on with
    the next library, not the next candidate. On
    exhaustion recurses into the parent registry (+0x60); with no parent
    the out record is zeroed (None).
    """
    reg = registry
    while not _is_null_qword(reg):
        for lib in reversed(_field(reg, "libraries")):
            candidates = lib.map_get(type_name)
            if not candidates:
                continue
            for candidate in candidates:
                if candidate.matches(name):
                    record = _field(candidate, "record")
                    manager = _field(record, "manager")
                    if manager is None or (
                            type(manager) is int
                            and manager & 0xFFFFFFFFFFFFFFFF == 0):
                        # 0x5ff9db7/0x5ff9dba skip the clone, then
                        # 0x5ff9de1 finds the record empty and
                        # 0x5ff9def steps to the next library.
                        break
                    return record.clone()
        reg = _field(reg, "parent")
    return None


def dispatch(registry, name, out_slot, invokers,
             type_name=TYPE_BLOCK_CIPHER):
    """0x5ff9fe0: build the named object into `out_slot`.

    `invokers` maps an invoker address to a callable
    ``(record, name, raw_slot, message_slot) -> raw_ptr`` modelling the
    creator lambda: it stores the new raw object pointer at the slot and
    returns it, or returns None on failure, optionally writing an error
    message into `message_slot[0]` (the 4th argument, 0x5ffa069).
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
    message_slot = [""]  # 0x5ffa074: size 0 before the call
    raw = invokers[_field(record, "invoker")](record, name, raw_slot,
                                              message_slot)
    # 0x5ffa0cd..0x5ffa0e2: manager op 3 runs on the null path as well,
    # which rejoins at 0x5ffa0af (from 0x5ffa3a2 and 0x5ffa3de).
    record.destroy()
    if _is_null_qword(raw):
        # 0x5ffa2f8/0x5ffa30a: a non-empty factory message is msg1
        # (0x5ffa3b0..0x5ffa3d9); otherwise msg1 is "Could not load <type>".
        message = message_slot[0] or "Could not load " + type_name
        # 0x5ffa173..0x5ffa180: an object left in the slot is destroyed
        # through its vtable slot 1 unless null.
        leftover, raw_slot[0] = raw_slot[0], None
        if not _is_null_qword(leftover) and hasattr(leftover, "destroy"):
            leftover.destroy()
        return (Status(K_INVALID_ARGUMENT, status_message(message, name)),
                out_slot)
    if _is_null_qword(raw_slot[0]):
        return (Status(K_INVALID_ARGUMENT,
                       status_message(
                           "Cannot make a shared " + type_name
                           + " from unguarded one ", name)),
                out_slot)
    control = ControlBlock(raw_slot[0],
                           _get_strict(CTRL_VTABLE_BY_TYPE, type_name, CTRL_VTABLE))
    out_slot.store(raw_slot[0], control)
    return Status(K_OK), out_slot


def rot13_creator(record, name, raw_slot, message_slot):
    """The ROT13 creator 0x5ff7120: stores the new cipher, returns it."""
    obj = ("ROT13BlockCipher", 32)
    raw_slot[0] = obj
    return obj


def ctr_creator(record, name, raw_slot, message_slot):
    """The CTR creator 0x5ff6d60: stores the new provider, returns it."""
    obj = ("CTREncryptionProvider", name)
    raw_slot[0] = obj
    return obj


def test_creator(record, name, raw_slot, message_slot):
    """The 1://test creator 0x5ff6a00: stores the new provider, returns it."""
    obj = ("CTREncryptionProvider", name)
    raw_slot[0] = obj
    return obj


def null_creator(record, name, raw_slot, message_slot):
    """A creator that fails: returns null without storing anything."""
    return None


def unguarded_creator(record, name, raw_slot, message_slot):
    """A creator that returns a raw pointer without storing it in the slot."""
    return ("OrphanCipher", name)


DEFAULT_INVOKERS = {
    0x5FF7120: rot13_creator,
    0x5FF6D60: ctr_creator,
    0x5FF6A00: test_creator,
}
