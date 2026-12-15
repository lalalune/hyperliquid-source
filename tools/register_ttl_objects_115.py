"""Model of node #115's RegisterTtlObjects registrar.

Pins the complete behavior of ``rocksdb::RegisterTtlObjects``
(creator 0x6208290..0x6208afa, catalogue 1,882/2,154, 87.37%
published-crate rebuild), reached exactly once through the
once-wrapper 0x6202da0 (pthread_once on the control at 0x65093a8,
callable 0x62069f0 via the TLS __once_callable slots) from two
entry points:

  * ``rocksdb::DBWithTTL::Open`` (0x6206100..0x62065e5) at
    call site 0x620615d, and
  * ``rocksdb::DBWithTTLImpl::CreateColumnFamilyWithTtl``
    (0x6205d20..0x6205e08) at call site 0x6205d61.

The register function 0x62069f0..0x6206d29:

  * calls the registry getter 0x61f92b0 (pinned by PR #4015),
    builds a 0x90-byte make_shared ObjectLibrary block named
    ``TTL`` (control-block vtable 0x64d00f0, counts 0x100000001
    from the global at 0x459b20) and appends it to the
    ObjectRegistry libraries vector under the registry mutex
    (registry+0x98; full vector goes through vec-insert
    0x5ff7960, pinned by PR #4015; the use-count bump is a
    ``lock addl`` gated on the byte at GOT 0x64ed290);
  * invokes the creator through a std::function (functor
    0x6208290, manager 0x6201000, invoker 0x6200a30) with the
    library and an empty-string name, then destroys the function
    (manager op 3) and releases the registry copy.

The creator registers three FactoryEntry records (each an
operator-new 0x30 block with an operator-new 0x70 PatternEntry):

  1. name ``MergeOperator``, creator invoker 0x62056b0 /
     manager 0x62009a0, pattern ``TtlMergeOperator``,
     FactoryEntry vtable 0x64d86a0 -- inline find-or-insert
     0x5fd1da0 (pinned by PR #3983) plus vector append;
  2. name ``CompactionFilterFactory``, creator invoker
     0x6205c60 / manager 0x62009d0, pattern
     ``TtlCompactionFilterFactory``, FactoryEntry vtable
     0x64d9d38 -- through the register helper 0x5ff8260
     (pinned by PR #4028);
  3. name ``CompactionFilter``, creator invoker 0x6202ca0 /
     manager 0x6200a00, pattern ``TtlCompactionFilter``,
     FactoryEntry vtable 0x64d7da0 -- inline find-or-insert
     plus vector append.

All three PatternEntry records have empty sub-pattern and
element vectors and flag 1, so matching is exact-match only
(per the PR #3983 matcher semantics).  The creator ends by
calling count 0x61f8700 (pinned by PR #3983) on the library;
both the returned total-entry count and the element-count out
value are discarded.

The creator lambdas build default (empty) objects:

  * MergeOperator (invoker 0x62056b0): new 0x38, C1 0x6205560
    with an empty shared_ptr<MergeOperator> and a null
    SystemClock, registers ``TtlMergeOptions`` (global
    0x6509480); installs into the out unique_ptr (replacing
    and D1-destroying any previous object) and returns the
    new pointer;
  * CompactionFilterFactory (invoker 0x6205c60): new 0x40,
    C2 0x6205790 with ttl 0, a null clock and an empty
    shared_ptr<CompactionFilterFactory>, registers
    ``UserOptions`` (global 0x6509400) and ``TTL`` (global
    0x6509440); installs into the out unique_ptr and returns
    the new pointer;
  * CompactionFilter (invoker 0x6202ca0): new 0x40, C2
    0x6202a10 with ttl 0, a null clock, a null filter and an
    empty unique_ptr, registers ``TTL`` (global 0x6509440)
    and ``UserFilter`` (global 0x65093c0); returns the raw
    pointer directly, installing into no out slot.

Consumers (cited by call site, FDE and catalogue row, not
re-excerpted): ``DBWithTTLImpl::SanitizeOptions``
(0x6205a00..0x6205c18) calls the MergeOperator C1 at
0x6205aa0, the CompactionFilter C2 at 0x6205a5d and the
CompactionFilterFactory C2 at 0x6205b6c;
``TtlCompactionFilterFactory::CreateCompactionFilter``
(0x6202ba0..0x6202c60) calls the CompactionFilter C2 at
0x6202c01.

Object layouts (all three objects carry a 0x18-byte field at
+0x08, zeroed by their ctors; the CompactionFilter ctor's
unwind path destroys it as a std::vector<std::string>,
element stride 0x30):

  * TtlMergeOperator, 0x38 bytes, vtable 0x64d9558
    (header 0x64d9548, typeinfo N7rocksdb16TtlMergeOperatorE):
    +0x08 vector<string>, +0x20 shared_ptr<MergeOperator>
    (ptr + control block), +0x30 SystemClock*.
  * TtlCompactionFilterFactory, 0x40 bytes, vtable 0x64d9718
    (header 0x64d9708, typeinfo
    N7rocksdb26TtlCompactionFilterFactoryE): +0x08
    vector<string>, +0x20 ttl (int), +0x28 SystemClock*,
    +0x30 shared_ptr<CompactionFilterFactory>.
  * TtlCompactionFilter, 0x40 bytes, vtable 0x64d9630
    (header 0x64d9620, typeinfo N7rocksdb19TtlCompactionFilterE):
    +0x08 vector<string>, +0x20 const CompactionFilter*,
    +0x28 owned unique_ptr<CompactionFilter> pointer, +0x30
    ttl (int), +0x38 SystemClock*.

FactoryEntry layout (0x30 bytes): +0x00 vtable, +0x08
PatternEntry*, +0x10..+0x20 the std::function functor
storage (16 zero bytes for these stateless lambdas), +0x20
manager, +0x28 invoker.  D2 installs the base vtable, calls
manager(this+0x10, this+0x10, op 3) when the manager is
non-null, then deletes the PatternEntry through its vtable
slot 1; D0 adds operator delete(node, 0x30).  Slots 2/3
forward to the PatternEntry vtable slots 2 (Matches
0x61f8670) and 3 (accessor 0x61f8120).

ObjectLibrary layout (0x80-byte object inside the 0x90-byte
make_shared block; control block is the first 0x10 bytes:
vtable 0x64d00f0, counts 0x100000001): +0x00 mutex (0x28
bytes, zero-initialized), +0x28 unordered_map (0x38 bytes:
buckets = single-bucket self-pointer, bucket_count 1,
before_begin 0, element_count 0, max_load_factor 1.0f,
next_resize 0, single_bucket 0), +0x60 name string (``TTL``).

CORRECTION to PR #4028: the 1.0f word at block+0x58 is the
unordered_map's max_load_factor (library+0x48), not a
library version float -- the 0x80-byte library object
(0x28 mutex + 0x38 map + 0x20 name) has no version field.

Environment limits: no cargo/rustc on this VM; the model is
the deterministic Python layer, verified against the raw
binary.
"""

# --- pinned addresses -------------------------------------------------

TRIGGER_OPEN = 0x6206100
TRIGGER_OPEN_CALL = 0x620615D
TRIGGER_CREATE_CF = 0x6205D20
TRIGGER_CREATE_CF_CALL = 0x6205D61
ONCE_WRAPPER = 0x6202DA0
ONCE_CONTROL = 0x65093A8
REGISTER_FN = 0x62069F0
REGISTER_MANAGER = 0x6201000
REGISTER_INVOKER = 0x6200A30
CREATOR = 0x6208290
CREATOR_COLD = 0x62080A4
REGISTER_HELPER = 0x5FF8260  # pinned by PR #4028
REG_GETTER = 0x61F92B0  # pinned by PR #4015
FIND_OR_INSERT = 0x5FD1DA0  # pinned by PR #3983
VEC_INSERT = 0x5FD17C0  # pinned by PR #3983
VEC_INSERT_LIBRARIES = 0x5FF7960  # pinned by PR #4015
COUNT = 0x61F8700  # pinned by PR #3983
SHARED_PTR_RELEASE = 0x5D350C0  # pinned by PR #4015
REGISTER_OPTIONS = 0x6099CE0  # Configurable::RegisterOptions
STRING_BUILD = 0x6201040
STRING_ASSIGN = 0x62010F0

LIBRARY_VTABLE = 0x64D00F0
LIBRARY_TYPEINFO = 0x64CF808
LIBRARY_COUNTS = 0x100000001
LIBRARY_NAME = "TTL"

PATTERN_VTABLE = 0x64D8ED0
PATTERN_TYPEINFO = 0x64D8E90

CREATORS = {
    "MergeOperator": {
        "invoke": 0x62056B0, "manager": 0x62009A0,
        "typeinfo": 0x64D9350, "kind": "MergeOperator",
        "pattern": "TtlMergeOperator",
        "factory_vtable": 0x64D86A0,
        "factory_typeinfo": 0x64D85E0,
    },
    "CompactionFilterFactory": {
        "invoke": 0x6205C60, "manager": 0x62009D0,
        "typeinfo": 0x64D9360, "kind": "CompactionFilterFactory",
        "pattern": "TtlCompactionFilterFactory",
        "factory_vtable": 0x64D9D38,
        "factory_typeinfo": 0x64D9338,
    },
    "CompactionFilter": {
        "invoke": 0x6202CA0, "manager": 0x6200A00,
        "typeinfo": 0x64D9370, "kind": "CompactionFilter",
        "pattern": "TtlCompactionFilter",
        "factory_vtable": 0x64D7DA0,
        "factory_typeinfo": 0x64D7D50,
    },
}

MERGE_OPERATOR_CTOR = 0x6205560
MERGE_OPERATOR_VTABLE = 0x64D9558
MERGE_OPERATOR_TYPEINFO = "N7rocksdb16TtlMergeOperatorE"
MERGE_OPERATOR_SIZE = 0x38
MERGE_OPERATOR_OPTIONS = ("TtlMergeOptions", 0x6509480)

FILTER_FACTORY_CTOR = 0x6205790
FILTER_FACTORY_VTABLE = 0x64D9718
FILTER_FACTORY_TYPEINFO = "N7rocksdb26TtlCompactionFilterFactoryE"
FILTER_FACTORY_SIZE = 0x40
FILTER_FACTORY_OPTIONS = (("UserOptions", 0x6509400),
                          ("TTL", 0x6509440))

FILTER_CTOR = 0x6202A10
FILTER_VTABLE = 0x64D9630
FILTER_TYPEINFO = "N7rocksdb19TtlCompactionFilterE"
FILTER_SIZE = 0x40
FILTER_OPTIONS = (("TTL", 0x6509440), ("UserFilter", 0x65093C0))

SANITIZE_OPTIONS = 0x6205A00
SANITIZE_MO_CALL = 0x6205AA0
SANITIZE_CF_CALL = 0x6205A5D
SANITIZE_CFF_CALL = 0x6205B6C
CREATE_COMPACTION_FILTER = 0x6202BA0
CREATE_COMPACTION_FILTER_CALL = 0x6202C01


# --- small helpers ----------------------------------------------------

class GrowableVector:
    """std::vector growth as used by the libraries vector and the
    per-name FactoryEntry vectors: capacity doubles on growth
    (vec-insert 0x5fd17c0 / 0x5ff7960), elements are preserved
    in order."""

    def __init__(self):
        self.items = []
        self.capacity = 0

    def _grow(self):
        self.capacity = 1 if self.capacity == 0 else 2 * self.capacity

    def append(self, item):
        if type(item) is bool or type(item) is float or (isinstance(item, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(item) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("item must be exact")
        if len(self.items) == self.capacity:
            self._grow()
        self.items.append(item)

    def __len__(self):
        return len(self.items)


class StdFunction:
    """A libstdc++ std::function over a stateless lambda: 16 bytes
    of functor storage (all zeros here), a manager at +0x10 and
    an invoker at +0x18.  Manager ops (pinned by PR #4028):
    0 stores the typeinfo address at *to; 1 stores from at *to
    (functor clone); 2 and 3 return False with no memory effect
    (the effective clone is the bitwise pair copy; destroy is a
    no-op for stateless lambdas)."""

    def __init__(self, functor, manager, invoker, typeinfo,
                 target=None):
        if type(functor) is bool or type(functor) is float or (isinstance(functor, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(functor) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("functor must be exact")
        if type(manager) is bool or type(manager) is float or (isinstance(manager, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(manager) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("manager must be exact")
        if type(invoker) is bool or type(invoker) is float or (isinstance(invoker, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(invoker) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("invoker must be exact")
        if type(typeinfo) is bool or type(typeinfo) is float or (isinstance(typeinfo, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(typeinfo) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("typeinfo must be exact")
        if type(target) is bool or type(target) is float or (isinstance(target, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(target) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("target must be exact")
        self.functor = functor
        self.manager = manager
        self.invoker = invoker
        self.typeinfo = typeinfo
        self.target = target
        self._manager_slot = None

    def invoke(self, *args):
        """The invoker (an arg-shifting tail-jump thunk) calls
        the functor with the shifted arguments."""
        if self.target is None:
            raise ValueError("no target bound to this std::function")
        return self.target(*args)

    def manager_call(self, to, from_, op):
        if type(to) is bool or type(to) is float or (isinstance(to, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(to) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("to must be exact")
        if type(from_) is bool or type(from_) is float or (isinstance(from_, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(from_) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("from_ must be exact")
        _exact_int(op, "op", 1 << 512, -(1 << 512))
        if op == 0:
            to[0] = self.typeinfo
            return True
        if op == 1:
            to[0] = from_[0]
            return True
        if op in (2, 3):
            return False
        raise ValueError("unknown manager op %d" % op)

    def clone(self):
        """Bitwise copy of the (manager, invoker) pair; the
        manager op 2 call the compiler emits is a no-op."""
        return StdFunction(self.functor, self.manager,
                           self.invoker, self.typeinfo)

    def destroy(self):
        """Manager op 3: a no-op for these stateless lambdas."""
        self.manager_call([None], [None], 3)


class OutSlot:
    """The out unique_ptr slot a creator installs into.  The
    machine takes the slot behind one more indirection (the
    invoker loads *(rdx) as the slot address, then replaces the
    stored pointer); the model collapses that level.  Installing
    destroys any previous object through its vtable slot 1
    (D1)."""

    def __init__(self):
        self.ptr = None
        self.disposed = []

    def install(self, new):
        if type(new) is bool or type(new) is float or (isinstance(new, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(new) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("new must be exact")
        old = self.ptr
        self.ptr = new
        if old is not None:
            old.destroy_via_d1()
            self.disposed.append(old)
        return new


# --- records ----------------------------------------------------------

class PatternEntry:
    """0x70-byte record: +0x00 vtable, +0x08 std::string pattern,
    +0x28 size_t pattern-length copy, +0x30 vector<string>
    sub-patterns, +0x48 bool byte (1), +0x50 pointer (0),
    +0x58 vector<0x28-byte> elements (string + mode u32 at
    +0x20).  All three TTL records have empty sub-pattern and
    element vectors."""

    SIZE = 0x70

    def __init__(self, pattern):
        _exact_str(pattern, "pattern")
        self.vtable = PATTERN_VTABLE
        self.typeinfo = PATTERN_TYPEINFO
        self.pattern = pattern
        self.pattern_length = len(pattern)
        self.sub_patterns = []
        self.flag = 1
        self.pointer = 0
        self.elements = []

    def matches(self, name):
        """Matcher per PR #3983 (str-match 0x61f8430 +
        elem-match 0x61f8280): an empty +0x58 vector means
        exact match only (flag not checked); otherwise the
        query must start with the pattern, every element must
        match in sequence, and the tail is decided by the last
        element's mode (2: reach the end; 3/4: remainder after
        an optional '-' is digits / dotted digits with at least
        one digit; other modes accept)."""
        _exact_str(name, "name")
        if not self.elements:
            return name == self.pattern
        if not name.startswith(self.pattern):
            return False
        pos = len(self.pattern)
        for i, (text, mode) in enumerate(self.elements):
            if i == 0:
                prev_mode = 2
            else:
                prev_mode = self.elements[i - 1][1]
            if prev_mode == 2:
                if not name.startswith(text, pos):
                    return False
                pos += len(text)
            elif prev_mode == 3:
                if not name.startswith(text, pos):
                    return False
                pos += len(text)
            else:
                if not name.startswith(text, pos):
                    return False
                pos += len(text)
        tail = name[pos:]
        last_mode = self.elements[-1][1]
        if last_mode == 2:
            return tail == ""
        if last_mode in (3, 4):
            if tail.startswith("-"):
                tail = tail[1:]
            if last_mode == 3:
                return tail.isdigit() and len(tail) > 0
            parts = tail.split(".")
            return (len(parts) > 0
                    and all(p.isdigit() and p for p in parts))
        return True


class FactoryEntry:
    """0x30-byte record: +0x00 vtable, +0x08 PatternEntry*,
    +0x10..+0x20 std::function functor storage (zeros),
    +0x20 manager, +0x28 invoker."""

    SIZE = 0x30

    def __init__(self, name, pattern, creator):
        _exact_str(name, "name")
        _exact_str(pattern, "pattern")
        if type(creator) is bool or type(creator) is float or (isinstance(creator, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(creator) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("creator must be exact")
        self.name = name
        self.pattern_entry = PatternEntry(pattern)
        self.functor = 0
        self.manager = creator["manager"]
        self.invoker = creator["invoke"]
        self.vtable = creator["factory_vtable"]
        self.typeinfo = creator["factory_typeinfo"]
        self.creator = creator
        self.destroyed = False

    def destroy_d2(self):
        """D2: install the base vtable, call manager(op 3) when
        non-null (a no-op here), delete the PatternEntry via
        its D0 (vtable slot 1)."""
        if self.manager is not None:
            StdFunction(self.functor, self.manager, self.invoker,
                        self.creator["typeinfo"]).destroy()
        self.pattern_entry = None
        self.destroyed = True

    def destroy_d0(self):
        self.destroy_d2()
        # operator delete(node, 0x30) -- the block is freed.

    def matches(self, name):
        _exact_str(name, "name")
        return self.pattern_entry.matches(name)

    def accessor(self):
        """Forward to the PatternEntry vtable slot 3."""
        return self.pattern_entry


class ObjectLibrary:
    """0x80-byte object inside the 0x90-byte make_shared block
    (control block is the first 0x10 bytes: vtable 0x64d00f0,
    counts 0x100000001).  +0x00 mutex (0x28, zeroed), +0x28
    unordered_map (0x38: buckets = single-bucket self-pointer,
    bucket_count 1, before_begin 0, element_count 0,
    max_load_factor 1.0f, next_resize 0, single_bucket 0),
    +0x60 name string."""

    BLOCK_SIZE = 0x90
    SIZE = 0x80

    def __init__(self, name=LIBRARY_NAME):
        _exact_str(name, "name")
        self.vtable = LIBRARY_VTABLE
        self.typeinfo = LIBRARY_TYPEINFO
        self.counts = LIBRARY_COUNTS
        self.name = name
        self.mutex_locked = False
        self.map_buckets = 1
        self.map_element_count = 0
        self.map_max_load_factor = 1.0
        self.entries = {}  # name -> GrowableVector[FactoryEntry]

    def lock(self):
        assert not self.mutex_locked
        self.mutex_locked = True

    def unlock(self):
        assert self.mutex_locked
        self.mutex_locked = False

    def register(self, name, entry):
        """find-or-insert 0x5fd1da0 on the map, then append one
        qword to that name's vector (vec-insert 0x5fd17c0 on
        the full path)."""
        _exact_str(name, "name")
        _exact_obj(entry, "entry")
        vec = self.entries.get(name)
        if vec is None:
            vec = GrowableVector()
            self.entries[name] = vec
            self.map_element_count += 1
        vec.append(entry)

    def count(self):
        """count 0x61f8700: returns (total entries, element
        count).  Locks the library mutex while counting."""
        self.lock()
        try:
            total = sum(len(v) for v in self.entries.values())
            return total, self.map_element_count
        finally:
            self.unlock()

    def find_factory(self, name):
        _exact_str(name, "name")
        vec = self.entries.get(name)
        return list(vec.items) if vec is not None else []


class ObjectRegistry:
    """The ObjectRegistry copy the register function works on:
    the libraries vector lives at +0x00 (begin/end/capacity)
    and its mutex at +0x98."""

    def __init__(self):
        self.libraries = GrowableVector()
        self.mutex_locked = False

    def append_library(self, library):
        _exact_obj(library, "library")
        self.libraries.append(library)


# --- the three TTL objects --------------------------------------------

class TtlObject:
    """Shared shape of the three created objects: a 0x18-byte
    vector<string> at +0x08 (zeroed by the ctor; the
    CompactionFilter ctor's unwind path destroys it element
    by element, stride 0x30), the installed vtable, and the
    options registered through Configurable::RegisterOptions
    0x6099ce0."""

    def __init__(self, vtable, typeinfo, size):
        _exact_int(vtable, "vtable", 1 << 512, -(1 << 512))
        if type(typeinfo) is bool or type(typeinfo) is float or (isinstance(typeinfo, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(typeinfo) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("typeinfo must be exact")
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        self.vtable = vtable
        self.typeinfo = typeinfo
        self.size = size
        self.options_vector = []
        self.options = []  # (name, global, field) triples
        self.destroyed_via_d1 = False

    def register_options(self, name, option_global, field):
        _exact_str(name, "name")
        if type(option_global) is bool or type(option_global) is float or (isinstance(option_global, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(option_global) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("option_global must be exact")
        if type(field) is bool or type(field) is float or (isinstance(field, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(field) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("field must be exact")
        self.options.append((name, option_global, field))

    def destroy_via_d1(self):
        self.destroyed_via_d1 = True


class TtlMergeOperator(TtlObject):
    """C1 0x6205560 (0x38 bytes): +0x20 shared_ptr<MergeOperator>
    (ptr + control block, use-count bump gated on the byte at
    GOT 0x64ed290), +0x30 SystemClock*.  Registers
    ``TtlMergeOptions`` (global 0x6509480)."""

    def __init__(self, wrapped=None, wrapped_cb=None, clock=None):
        if type(wrapped) is bool or type(wrapped) is float or (isinstance(wrapped, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("wrapped must be exact")
        if type(wrapped_cb) is bool or type(wrapped_cb) is float or (isinstance(wrapped_cb, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped_cb) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("wrapped_cb must be exact")
        if type(clock) is bool or type(clock) is float or (isinstance(clock, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(clock) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("clock must be exact")
        super().__init__(MERGE_OPERATOR_VTABLE,
                         MERGE_OPERATOR_TYPEINFO, MERGE_OPERATOR_SIZE)
        self.wrapped = wrapped
        self.wrapped_cb = wrapped_cb
        self.clock = clock
        name, option_global = MERGE_OPERATOR_OPTIONS
        self.register_options(name, option_global, "wrapped_shared_ptr")


class TtlCompactionFilterFactory(TtlObject):
    """C2 0x6205790 (0x40 bytes): +0x20 ttl (int), +0x28
    SystemClock*, +0x30 shared_ptr<CompactionFilterFactory>.
    Registers ``UserOptions`` (global 0x6509400) and ``TTL``
    (global 0x6509440).  Unwind path installs base vtable
    0x64d3430 and calls base destructor 0x5d35b50."""

    BASE_VTABLE = 0x64D3430
    BASE_DTOR = 0x5D35B50

    def __init__(self, ttl=0, clock=None, wrapped=None,
                 wrapped_cb=None):
        _exact_int(ttl, "ttl", 1 << 512, -(1 << 512))
        if type(clock) is bool or type(clock) is float or (isinstance(clock, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(clock) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("clock must be exact")
        if type(wrapped) is bool or type(wrapped) is float or (isinstance(wrapped, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("wrapped must be exact")
        if type(wrapped_cb) is bool or type(wrapped_cb) is float or (isinstance(wrapped_cb, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped_cb) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("wrapped_cb must be exact")
        super().__init__(FILTER_FACTORY_VTABLE,
                         FILTER_FACTORY_TYPEINFO, FILTER_FACTORY_SIZE)
        self.ttl = ttl
        self.clock = clock
        self.wrapped = wrapped
        self.wrapped_cb = wrapped_cb
        for name, option_global in FILTER_FACTORY_OPTIONS:
            field = ("wrapped_shared_ptr" if name == "UserOptions"
                     else "ttl")
            self.register_options(name, option_global, field)


class TtlCompactionFilter(TtlObject):
    """C2 0x6202a10 (0x40 bytes): +0x20 const CompactionFilter*
    (the moved unique_ptr's object when the const arg is null),
    +0x28 owned unique_ptr pointer, +0x30 ttl (int), +0x38
    SystemClock*.  Registers ``TTL`` (global 0x6509440) and
    ``UserFilter`` (global 0x65093c0).  Unwind path installs
    base vtables 0x64d93e0 then 0x64d3430, destroying the owned
    filter and the +0x08 string vector between them."""

    BASE_VTABLES = (0x64D93E0, 0x64D3430)

    def __init__(self, ttl=0, clock=None, filter_=None,
                 owned=None):
        _exact_int(ttl, "ttl", 1 << 512, -(1 << 512))
        if type(clock) is bool or type(clock) is float or (isinstance(clock, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(clock) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("clock must be exact")
        if type(filter_) is bool or type(filter_) is float or (isinstance(filter_, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(filter_) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("filter_ must be exact")
        if type(owned) is bool or type(owned) is float or (isinstance(owned, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(owned) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("owned must be exact")
        super().__init__(FILTER_VTABLE, FILTER_TYPEINFO,
                         FILTER_SIZE)
        self.filter = filter_ if filter_ is not None else owned
        self.owned = owned
        self.ttl = ttl
        self.clock = clock
        for name, option_global in FILTER_OPTIONS:
            field = "ttl" if name == "TTL" else "filter"
            self.register_options(name, option_global, field)


# --- creators -----------------------------------------------------------

def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_int(COUNT, "count", 1 << 512, -(1 << 512))
    _exact_int(CREATE_COMPACTION_FILTER, "create compaction filter", 1 << 512, -(1 << 512))
    _exact_int(CREATE_COMPACTION_FILTER_CALL, "create compaction filter call", 1 << 512, -(1 << 512))
    _exact_int(CREATOR, "creator", 1 << 512, -(1 << 512))
    _exact_dict(CREATORS, "creators")
    _exact_pinned(CREATORS, "creators")
    _exact_int(CREATOR_COLD, "creator cold", 1 << 512, -(1 << 512))
    _exact_dict(CREATOR_FUNCS, "creator funcs")
    _exact_int(FILTER_CTOR, "filter ctor", 1 << 512, -(1 << 512))
    _exact_int(FILTER_FACTORY_CTOR, "filter factory ctor", 1 << 512, -(1 << 512))
    _exact_tuple(FILTER_FACTORY_OPTIONS, "filter factory options")
    _exact_pinned(FILTER_FACTORY_OPTIONS, "filter factory options")
    _exact_int(FILTER_FACTORY_SIZE, "filter factory size", 1 << 512, -(1 << 512))
    _exact_str(FILTER_FACTORY_TYPEINFO, "filter factory typeinfo")
    _exact_int(FILTER_FACTORY_VTABLE, "filter factory vtable", 1 << 512, -(1 << 512))
    _exact_tuple(FILTER_OPTIONS, "filter options")
    _exact_pinned(FILTER_OPTIONS, "filter options")
    _exact_int(FILTER_SIZE, "filter size", 1 << 512, -(1 << 512))
    _exact_str(FILTER_TYPEINFO, "filter typeinfo")
    _exact_int(FILTER_VTABLE, "filter vtable", 1 << 512, -(1 << 512))
    _exact_int(FIND_OR_INSERT, "find or insert", 1 << 512, -(1 << 512))
    _exact_int(LIBRARY_COUNTS, "library counts", 1 << 512, -(1 << 512))
    _exact_str(LIBRARY_NAME, "library name")
    _exact_int(LIBRARY_TYPEINFO, "library typeinfo", 1 << 512, -(1 << 512))
    _exact_int(LIBRARY_VTABLE, "library vtable", 1 << 512, -(1 << 512))
    _exact_int(MERGE_OPERATOR_CTOR, "merge operator ctor", 1 << 512, -(1 << 512))
    _exact_tuple(MERGE_OPERATOR_OPTIONS, "merge operator options")
    _exact_pinned(MERGE_OPERATOR_OPTIONS, "merge operator options")
    _exact_int(MERGE_OPERATOR_SIZE, "merge operator size", 1 << 512, -(1 << 512))
    _exact_str(MERGE_OPERATOR_TYPEINFO, "merge operator typeinfo")
    _exact_int(MERGE_OPERATOR_VTABLE, "merge operator vtable", 1 << 512, -(1 << 512))
    _exact_int(ONCE_CONTROL, "once control", 1 << 512, -(1 << 512))
    _exact_int(ONCE_WRAPPER, "once wrapper", 1 << 512, -(1 << 512))
    _exact_int(PATTERN_TYPEINFO, "pattern typeinfo", 1 << 512, -(1 << 512))
    _exact_int(PATTERN_VTABLE, "pattern vtable", 1 << 512, -(1 << 512))
    _exact_int(REGISTER_FN, "register fn", 1 << 512, -(1 << 512))
    _exact_int(REGISTER_HELPER, "register helper", 1 << 512, -(1 << 512))
    _exact_int(REGISTER_INVOKER, "register invoker", 1 << 512, -(1 << 512))
    _exact_int(REGISTER_MANAGER, "register manager", 1 << 512, -(1 << 512))
    _exact_int(REGISTER_OPTIONS, "register options", 1 << 512, -(1 << 512))
    _exact_int(REG_GETTER, "reg getter", 1 << 512, -(1 << 512))
    _exact_int(SANITIZE_CFF_CALL, "sanitize cff call", 1 << 512, -(1 << 512))
    _exact_int(SANITIZE_CF_CALL, "sanitize cf call", 1 << 512, -(1 << 512))
    _exact_int(SANITIZE_MO_CALL, "sanitize mo call", 1 << 512, -(1 << 512))
    _exact_int(SANITIZE_OPTIONS, "sanitize options", 1 << 512, -(1 << 512))
    _exact_int(SHARED_PTR_RELEASE, "shared ptr release", 1 << 512, -(1 << 512))
    _exact_int(STRING_ASSIGN, "string assign", 1 << 512, -(1 << 512))
    _exact_int(STRING_BUILD, "string build", 1 << 512, -(1 << 512))
    _exact_int(TRIGGER_CREATE_CF, "trigger create cf", 1 << 512, -(1 << 512))
    _exact_int(TRIGGER_CREATE_CF_CALL, "trigger create cf call", 1 << 512, -(1 << 512))
    _exact_int(TRIGGER_OPEN, "trigger open", 1 << 512, -(1 << 512))
    _exact_int(TRIGGER_OPEN_CALL, "trigger open call", 1 << 512, -(1 << 512))
    _exact_int(VEC_INSERT, "vec insert", 1 << 512, -(1 << 512))
    _exact_int(VEC_INSERT_LIBRARIES, "vec insert libraries", 1 << 512, -(1 << 512))

def create_merge_operator(name, out_slot):
    """Invoker 0x62056b0: new 0x38, C1 with an empty shared_ptr
    and a null clock; installs into the out unique_ptr
    (replacing and D1-destroying any previous object) and
    returns the new pointer.  The name argument is ignored by
    the creator (the entry pattern is fixed)."""
    _exact_str(name, "name")
    _exact_obj(out_slot, "out_slot")
    obj = TtlMergeOperator(wrapped=None, wrapped_cb=None, clock=None)
    return out_slot.install(obj)


def create_compaction_filter_factory(name, out_slot):
    """Invoker 0x6205c60: new 0x40, C2 with ttl 0, a null clock
    and an empty shared_ptr; installs into the out unique_ptr
    and returns the new pointer."""
    _exact_str(name, "name")
    _exact_obj(out_slot, "out_slot")
    obj = TtlCompactionFilterFactory(ttl=0, clock=None)
    return out_slot.install(obj)


def create_compaction_filter(name):
    """Invoker 0x6202ca0: new 0x40, C2 with ttl 0, a null clock,
    a null filter and an empty unique_ptr; returns the raw
    pointer directly, installing into no out slot."""
    _exact_str(name, "name")
    return TtlCompactionFilter(ttl=0, clock=None, filter_=None,
                               owned=None)


CREATOR_FUNCS = {
    "MergeOperator": create_merge_operator,
    "CompactionFilterFactory": create_compaction_filter_factory,
    "CompactionFilter": create_compaction_filter,
}


# --- the registrar ------------------------------------------------------

class OnceControl:
    """pthread_once on the control at 0x65093a8: the first call
    runs the callable (register function 0x62069f0 via the TLS
    __once_callable slots); later calls are no-ops.  A
    pthread_once failure throws __throw_system_error."""

    def __init__(self):
        self.done = False
        self.runs = 0

    def run_once(self, fn):
        _exact_callable(fn, "fn")
        if self.done:
            return False
        self.runs += 1
        fn()
        self.done = True
        return True


ONCE = OnceControl()


def _creator(library, name):
    """Creator 0x6208290: registers the three entries, locking
    the library mutex around each registration block (block 1
    inline, block 2 inside the register helper, block 3
    inline), then calls count 0x61f8700 (both results
    discarded).  Block 1 uses inline find-or-insert + append;
    block 2 uses the register helper 0x5ff8260 (which moves
    the record pointer out of its slot and zeroes the slot);
    block 3 uses inline find-or-insert + append.  The name
    argument is ignored -- the register function always passes
    the empty string."""
    _exact_obj(library, "library")
    _exact_str(name, "name")
    assert name == ""
    for entry_name in ("MergeOperator", "CompactionFilterFactory",
                       "CompactionFilter"):
        creator = CREATORS[entry_name]
        entry = FactoryEntry(entry_name, creator["pattern"], creator)
        if entry_name == "CompactionFilterFactory":
            # Register helper: (library, name, slot) -- moves
            # the record pointer out of the slot.
            slot = [entry]
            _register_helper(library, entry_name, slot)
            assert slot[0] is None
        else:
            library.lock()
            try:
                library.register(entry_name, entry)
            finally:
                library.unlock()
    total, element_count = library.count()
    return total, element_count


def _register_helper(library, name, slot):
    """Register helper 0x5ff8260: locks the library mutex,
    builds the name string from the C-string literal, calls
    find-or-insert 0x5fd1da0 on the map, appends ONE qword
    (the record pointer, moved then zeroed) to that name's
    vector, unlocks."""
    _exact_obj(library, "library")
    _exact_str(name, "name")
    _exact_list(slot, "slot")
    library.lock()
    try:
        entry = slot[0]
        slot[0] = None
        library.register(name, entry)
    finally:
        library.unlock()


def register_ttl_objects(registry=None):
    """Register function 0x62069f0, invoked through the register
    std::function (functor 0x6208290, manager 0x6201000,
    invoker 0x6200a30) with the library and an empty-string
    name: creates the ``TTL`` ObjectLibrary, appends it to the
    registry libraries vector, runs the creator, destroys the
    std::function (manager op 3) and releases the registry
    copy."""
    if registry is not None:
        _exact_obj(registry, "registry")
    if registry is None:
        registry = ObjectRegistry()
    library = ObjectLibrary(LIBRARY_NAME)
    registry.append_library(library)
    fn = StdFunction(CREATOR, REGISTER_MANAGER, REGISTER_INVOKER,
                     "*Z18RegisterTtlObjectsEUlRKNSt7__cxx1112basic_"
                     "stringIcSt11char_traitsIcESaIcEEEPSt10unique_"
                     "ptrIN7rocksdb13MergeOperatorESt14default_"
                     "deleteIS9_EEPS4_E_", target=_creator)
    fn.invoke(library, "")
    fn.destroy()
    return registry


def ensure_ttl_registered():
    """Once-wrapper 0x6202da0: pthread_once on the control at
    0x65093a8 with the register function as the callable."""
    return ONCE.run_once(lambda: register_ttl_objects(_REGISTRY))


_REGISTRY = ObjectRegistry()


def _reset_state():
    """Test-only reset: the real once control and registry are
    process-global, so the tests reset them to re-run the flow."""
    global _REGISTRY, ONCE
    _REGISTRY = ObjectRegistry()
    ONCE = OnceControl()


def db_with_ttl_open():
    """DBWithTTL::Open 0x6206100: calls the once-wrapper at
    0x620615d first, then opens the database."""
    ensure_ttl_registered()
    return _REGISTRY


def create_column_family_with_ttl():
    """DBWithTTLImpl::CreateColumnFamilyWithTtl 0x6205d20:
    calls the once-wrapper at 0x6205d61 first, then sanitizes
    options (which constructs the TTL objects) and delegates
    to the base CreateColumnFamily."""
    ensure_ttl_registered()
    return _REGISTRY


def sanitize_options(ttl, clock=None, wrapped_merge=None,
                     wrapped_factory=None, wrapped_filter=None):
    """DBWithTTLImpl::SanitizeOptions 0x6205a00: constructs the
    three TTL objects -- MergeOperator C1 at 0x6205aa0,
    CompactionFilter C2 at 0x6205a5d, CompactionFilterFactory
    C2 at 0x6205b6c -- with the configured ttl/clock/wrapped
    instances."""
    _exact_int(ttl, "ttl", 1 << 512, -(1 << 512))
    if type(clock) is bool or type(clock) is float or (isinstance(clock, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(clock) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("clock must be exact")
    if type(wrapped_merge) is bool or type(wrapped_merge) is float or (isinstance(wrapped_merge, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped_merge) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("wrapped_merge must be exact")
    if type(wrapped_factory) is bool or type(wrapped_factory) is float or (isinstance(wrapped_factory, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped_factory) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("wrapped_factory must be exact")
    if type(wrapped_filter) is bool or type(wrapped_filter) is float or (isinstance(wrapped_filter, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped_filter) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("wrapped_filter must be exact")
    merge = TtlMergeOperator(wrapped=wrapped_merge, clock=clock)
    filt = TtlCompactionFilter(ttl=ttl, clock=clock,
                               filter_=wrapped_filter)
    factory = TtlCompactionFilterFactory(ttl=ttl, clock=clock,
                                         wrapped=wrapped_factory)
    return merge, filt, factory


def create_compaction_filter_from_factory(factory, ttl,
                                          clock=None,
                                          wrapped_filter=None):
    """TtlCompactionFilterFactory::CreateCompactionFilter
    0x6202ba0: calls the CompactionFilter C2 at 0x6202c01."""
    _exact_obj(factory, "factory")
    _exact_int(ttl, "ttl", 1 << 512, -(1 << 512))
    if type(clock) is bool or type(clock) is float or (isinstance(clock, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(clock) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("clock must be exact")
    if type(wrapped_filter) is bool or type(wrapped_filter) is float or (isinstance(wrapped_filter, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped_filter) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("wrapped_filter must be exact")
    return TtlCompactionFilter(ttl=ttl, clock=clock,
                               filter_=wrapped_filter)


def create(registry, name, pattern_name, out_slot=None):
    """Create through a registered entry: looks the name up in
    the TTL library, checks the pattern, and runs the creator
    lambda.  Returns the created object (and, for the two
    installing creators, the out slot's new contents)."""
    _exact_obj(registry, "registry")
    _exact_str(name, "name")
    _exact_str(pattern_name, "pattern_name")
    if out_slot is not None:
        _exact_obj(out_slot, "out_slot")
    if len(registry.libraries) == 0:
        return None
    entries = registry.libraries.items[0].find_factory(name)
    for entry in entries:
        if entry.matches(pattern_name):
            func = CREATOR_FUNCS[name]
            if name == "CompactionFilter":
                return func(pattern_name)
            return func(pattern_name, out_slot)
    return None
