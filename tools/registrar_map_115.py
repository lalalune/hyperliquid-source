"""Python model of node #115's ObjectRegistry registrar map lifecycle.

Pinned by research/work-items/RE-001-registrar-map-115 (RE-001):
the static init 0x620b470, the string-install helper 0x5f204e0, the
registrar unordered_map at 0x6509540, its 0x50-byte nodes, the map
destructor 0x620a500, and the ObjectRegistry ctor replay loop 0x61f91b0
(re-shipped from #4015).

The model is a small explicit-memory simulation: flat address-keyed
fields plus an allocation log, so tests can assert the exact operation
sequence the binary performs.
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



# --- pinned constants (see records.json) -----------------------------------

MAP_ADDR = 0x6509540
MAP_SIZE = 0x38
NODE_SIZE = 0x50

# _Hashtable field offsets within the map object.
MAP_BUCKETS = 0x00
MAP_BUCKET_COUNT = 0x08
MAP_BEFORE_BEGIN = 0x10
MAP_ELEMENT_COUNT = 0x18
MAP_MAX_LOAD_FACTOR = 0x20
MAP_NEXT_RESIZE = 0x28
MAP_SINGLE_BUCKET = 0x30

# _Hash_node field offsets within a node.
NODE_NXT = 0x00
NODE_KEY = 0x08        # std::string: ptr +0x08, length +0x10, capacity/SSO +0x18
NODE_VALUE = 0x28      # std::function: functor +0x28, manager +0x38, invoker +0x40
NODE_HASH = 0x48        # cached hash-code slot (layout inference)

# std::string field offsets within a string object.
STR_PTR = 0x00
STR_LEN = 0x08
STR_CAP = 0x10          # capacity; overlaps the SSO buffer start

# std::function field offsets within a function object.
FN_FUNCTOR = 0x00
FN_MANAGER = 0x10
FN_INVOKER = 0x18

SSO_LIMIT = 15
MAX_LOAD_FACTOR = 1.0
MAX_LOAD_FACTOR_BITS = 0x3F800000

STATIC_INIT_FDE = (0x620B470, 0x620B57D)
STRING_ASSIGN_FDE = (0x5F204E0, 0x5F205C3)
MAP_DTOR_FDE = (0x620A500, 0x620A5BD)
CTOR_FDE = (0x61F91B0, 0x61F9277)

# The three build-info literals installed by the static init.
BUILD_SHA = "6a436150417120a3f9732d65a2a5c2b8d19b60fc"
BUILD_TAG = "rocksdb_build_git_tag:v8.1.1"
BUILD_DATE = "rocksdb_build_date:2023-04-06 16:38:52"
NULL_CTOR_MESSAGE = "basic_string: construction from null is not valid"

# Census constants (reproduced by census.py).
MAP_LEA_SITES = (0x61F9234, 0x620B516)

def _exact(value, name, mask=(1 << 64) - 1):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _addr(value, name="address"):
    return _exact(value, name)


def _is_null_qword(value):
    # Node links and std::function managers are tested as whole
    # qwords (test %rbx,%rbx at 0x61f923f/0x620a50f, test %rbp,%rbp
    # at 0x620a564, test %rax,%rax at 0x620a52a): address 0 is
    # null, like None.
    return value is None or (type(value) is int
                             and value & ((1 << 64) - 1) == 0)


def _size(value, name="size"):
    if type(value) is not int or value < 0:
        raise ValueError("%s must be an exact count" % name)
    return value

STRING_HELPER_CALLS = 12
GETTER_CALLERS = (0x5FF88FC, 0x61F9420, 0x6206A3D)
CTOR_CALLER = 0x61F9380


class LogicError(Exception):
    """std::logic_error raised by the string helper on a null input."""



_MISSING = object()


def _require_fields(obj, *names):
    # A field deleted after construction used to crash the read
    # path with AttributeError -- in several paths only after
    # earlier state had already moved -- instead of the
    # ValueError every other malformed state gets. Preflight
    # before any state moves. Only an exact str key is the
    # documented field: a str-subclass key hash-equal to the
    # field name was found by attribute lookup, so the model
    # read a key that is not the documented field. A respelled
    # field refuses like a deleted one, before any state moves.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    for name in names:
        if type(state) is dict:
            if not any(type(key) is str and key == name
                       for key in state):
                raise ValueError("state is missing field %r" % name)
        elif getattr(obj, name, _MISSING) is _MISSING:
            raise ValueError("state is missing field %r" % name)


class Memory:
    """Flat address-keyed fields plus allocation tracking and an ops log."""

    def __init__(self):
        self.fields = {}
        self.blobs = {}
        self.cells = {}
        self.next_addr = 0x1000000
        self.ops = []

    def alloc(self, size):
        _require_fields(self, "fields", "blobs", "cells", "next_addr", "ops")
        size = _size(size, "allocation size")
        addr = _addr(self.next_addr, "next address")
        if addr in self.cells:
            raise ValueError("allocation collides with a live cell")
        # The bump pointer wraps at qword width like the address.
        self.next_addr = (addr + size) & ((1 << 64) - 1)
        self.cells[addr] = size
        self.ops.append(("alloc", addr, size))
        return addr

    def free(self, addr, size):
        _require_fields(self, "fields", "blobs", "cells", "next_addr", "ops")
        addr = _addr(addr)
        size = _size(size, "free size")
        if addr not in self.cells:
            raise AssertionError("free of unknown address %#x" % addr)
        if self.cells[addr] != size:
            raise AssertionError(
                "free size mismatch at %#x: got %d, expected %d"
                % (addr, size, self.cells[addr]))
        del self.cells[addr]
        self.ops.append(("free", addr, size))

    def put(self, addr, off, value):
        _require_fields(self, "fields", "blobs", "cells", "next_addr", "ops")
        # Address arithmetic wraps at qword width: a field at
        # 2^64-8 + 8 is the field at 0.
        self.fields[(_addr(addr) + _size(off, "offset"))
                    & ((1 << 64) - 1)] = value

    def get(self, addr, off, default=None):
        _require_fields(self, "fields", "blobs", "cells", "next_addr", "ops")
        return _get_strict(self.fields, (_addr(addr) + _size(off, "offset"))
            & ((1 << 64) - 1), default)


class StdString:
    """A libstdc++ std::string: ptr/len/capacity over the explicit heap."""

    def __init__(self, mem, addr):
        self.mem = mem
        self.addr = _addr(addr, "string address")

    def _set_fields(self, ptr, length, capacity):
        ptr = _addr(ptr, "string pointer")
        length = _size(length, "string length")
        capacity = _size(capacity, "string capacity")
        self.mem.put(self.addr, STR_PTR, ptr)
        self.mem.put(self.addr, STR_LEN, length)
        self.mem.put(self.addr, STR_CAP, capacity)

    @property
    def ptr(self):
        value = _get_strict(self.mem, self.addr, STR_PTR)
        return None if value is None else _addr(value, "string pointer")

    @property
    def length(self):
        value = _get_strict(self.mem, self.addr, STR_LEN)
        return None if value is None else _size(value,
                                                "string length")

    @property
    def capacity(self):
        value = _get_strict(self.mem, self.addr, STR_CAP)
        return None if value is None else _size(value,
                                                "string capacity")

    @property
    def sso_buffer(self):
        return (self.addr + STR_CAP) & ((1 << 64) - 1)

    def is_local(self):
        return self.ptr == self.sso_buffer

    def value(self):
        if self.is_local():
            return _get_strict(self.mem.blobs, self.sso_buffer, "")
        return _get_strict(self.mem.blobs, self.ptr, "")[:self.length]


def string_assign(mem, obj_addr, cstr):
    """The helper 0x5f204e0: install a const char* into a std::string.

    Returns the StdString. Raises LogicError on a null input, exactly as
    the binary's __throw_logic_error arm does.
    """
    if cstr is not None and type(cstr) is not str:
        raise ValueError("cstr must be exact text or None")
    obj_addr = _addr(obj_addr, "string address")
    s = StdString(mem, obj_addr)
    # The helper writes the SSO-buffer address into the data pointer first
    # (0x5f20502); a null input throws with length and capacity unwritten.
    mem.put(s.addr, STR_PTR, s.sso_buffer)
    if cstr is None:
        raise LogicError(NULL_CTOR_MESSAGE)
    # The length is strlen's (0x5f20517): the text ends at its first NUL.
    cstr = cstr.split("\0", 1)[0]
    n = len(cstr)
    if n <= SSO_LIMIT:
        # SSO path: copy into the inline buffer, NUL-terminate.
        mem.blobs[s.sso_buffer] = cstr
        s._set_fields(s.sso_buffer, n, n)
        mem.ops.append(("string_sso", obj_addr, n))
    else:
        # Heap path: _M_create(n, 0), then memcpy.
        buf = mem.alloc(n + 1)
        mem.blobs[buf] = cstr
        s._set_fields(buf, n, n)
        mem.ops.append(("string_heap", obj_addr, n))
    return s


def string_dispose(mem, obj_addr):
    """std::string::_M_dispose as used by the map destructor.

    Frees the heap buffer iff the data pointer is not the SSO buffer,
    with the sized delete (capacity + 1).
    """
    s = StdString(mem, obj_addr)
    if not s.is_local():
        mem.free(s.ptr, s.capacity + 1)


class StdFunction:
    """A libstdc++ std::function: functor/manager/invoker triple."""

    def __init__(self, mem, addr, manager=None):
        self.mem = mem
        self.addr = _addr(addr, "function address")
        mem.put(self.addr, FN_MANAGER, manager)

    @property
    def manager(self):
        return _get_strict(self.mem, self.addr, FN_MANAGER)


class RegistrarNode:
    """One 0x50-byte _Hash_node: nxt, key string, creator function, hash."""

    def __init__(self, mem, addr, name, manager):
        self.mem = mem
        self.addr = _addr(addr, "node address")
        mem.put(self.addr, NODE_NXT, None)
        mem.put(self.addr, NODE_HASH, None)
        string_assign(mem, self.addr + NODE_KEY, name)
        self.creator = StdFunction(mem, self.addr + NODE_VALUE,
                                   manager=manager)

    @property
    def key(self):
        return StdString(self.mem, self.addr + NODE_KEY)

    @property
    def nxt(self):
        return _get_strict(self.mem, self.addr, NODE_NXT)

    @nxt.setter
    def nxt(self, value):
        self.mem.put(self.addr, NODE_NXT,
                     None if value is None else _addr(value, "next"))


class RegistrarMap:
    """The std::unordered_map at 0x6509540 (0x38 bytes)."""

    def __init__(self, mem, addr=MAP_ADDR):
        self.mem = mem
        self.addr = _addr(addr, "map address")

    def _set(self, off, value):
        _require_fields(self, "mem", "addr")
        self.mem.put(self.addr, off, value)

    def _get(self, off, default=None):
        _require_fields(self, "mem", "addr")
        return self.mem.get(self.addr, off, default)

    @property
    def buckets(self):
        return self._get(MAP_BUCKETS)

    @property
    def bucket_count(self):
        return self._get(MAP_BUCKET_COUNT)

    @property
    def before_begin(self):
        return self._get(MAP_BEFORE_BEGIN)

    @property
    def element_count(self):
        return self._get(MAP_ELEMENT_COUNT)

    @property
    def max_load_factor(self):
        return self._get(MAP_MAX_LOAD_FACTOR)

    @property
    def next_resize(self):
        return self._get(MAP_NEXT_RESIZE)

    @property
    def single_bucket(self):
        return (self.addr + MAP_SINGLE_BUCKET) & ((1 << 64) - 1)

    def is_empty_state(self):
        """The exact empty-state invariant the static init establishes."""
        return (
            self.buckets == self.single_bucket
            and type(self.bucket_count) is int
            and self.bucket_count == 1
            and _is_null_qword(self.before_begin)
            and type(self.element_count) is int
            and self.element_count == 0
            and self.max_load_factor == MAX_LOAD_FACTOR
            and type(self.next_resize) is int
            and self.next_resize == 0
            and _is_null_qword(self._get(MAP_SINGLE_BUCKET))
        )

    def chain(self):
        """Node addresses in _M_before_begin chain order."""
        out = []
        seen = set()
        node = self.before_begin
        while not _is_null_qword(node):
            node = _addr(node, "node address")
            if node in seen:
                raise ValueError("cyclic registrar chain")
            seen.add(node)
            out.append(node)
            node = _get_strict(self.mem, node, NODE_NXT)
        return out


def static_init(mem):
    """The static init 0x620b470: build-info strings + map init + atexit.

    Returns (registrar_map, build_strings, atexit_registrations) where the
    registrations are (function, argument) pairs in registration order.
    """
    strings = {}
    for addr, literal in ((0x65095C0, BUILD_SHA),
                          (0x65095A0, BUILD_TAG),
                          (0x6509580, BUILD_DATE)):
        strings[addr] = string_assign(mem, addr, literal)
    reg = RegistrarMap(mem)
    # In-place _Hashtable empty-state initialization (0x620b516..0x620b54e).
    reg._set(MAP_BUCKETS, reg.single_bucket)
    reg._set(MAP_BUCKET_COUNT, 1)
    reg._set(MAP_BEFORE_BEGIN, None)
    reg._set(MAP_ELEMENT_COUNT, 0)
    reg._set(MAP_MAX_LOAD_FACTOR, MAX_LOAD_FACTOR)
    reg._set(MAP_NEXT_RESIZE, 0)
    reg._set(MAP_SINGLE_BUCKET, None)
    # __cxa_atexit registrations, in order (the map's is the tail jmp).
    atexit = [
        ("std::string::~basic_string", 0x65095C0),
        ("std::string::~basic_string", 0x65095A0),
        ("std::string::~basic_string", 0x6509580),
        ("registrar_map_destructor", MAP_ADDR),
    ]
    return reg, strings, atexit


def ctor_replay(reg, add_library):
    """The ObjectRegistry ctor replay loop 0x61f91b0..0x61f9277.

    Walks the map's node chain and calls add_library(name, creator)
    per node, in chain order. Returns the list of (name, creator) pairs
    visited. On this target the map is empty, so the list is empty.
    """
    visited = []
    node = reg.before_begin
    while not _is_null_qword(node):
        name = StdString(reg.mem, node + NODE_KEY).value()
        creator = _get_strict(reg.mem, node + NODE_VALUE, FN_MANAGER)
        visited.append((name, creator))
        add_library(name, creator)
        node = _get_strict(reg.mem, node, NODE_NXT)
    return visited


def map_destroy(mem, reg):
    """The registrar-map destructor 0x620a500..0x620a5bd.

    Destroys every node in chain order (manager op 3, key-string
    dispose, sized free 0x50), then tears down the bucket array.
    A manager runs in the middle of the walk, so its writes are seen:
    only the current node's manager and successor are loaded before the
    call (0x620a523, 0x620a527); the key string (0x620a53d), later nodes, and the
    bucket fields (0x620a569, 0x620a56e) are loaded after it.
    Returns the list of (name, manager_called) pairs in destroy order.
    """
    # Validate bucket fields and walk the whole chain before
    # destroying any node: a cyclic chain, a non-callable
    # manager, or a bad string/cell refuses atomically, with no
    # manager called and nothing freed.
    count = _size(reg.bucket_count, "bucket count")
    buckets = _addr(reg.buckets, "buckets")
    for node in reg.chain():
        manager = _get_strict(mem, node + NODE_VALUE, FN_MANAGER)
        if not _is_null_qword(manager) and not callable(manager):
            raise ValueError("node manager must be callable or None")
        key = StdString(mem, node + NODE_KEY)
        if not key.is_local():
            if key.ptr is None or key.capacity is None \
                    or _get_strict(mem.cells, key.ptr) != key.capacity + 1:
                raise ValueError("key string heap cell is inconsistent")
        if _get_strict(mem.cells, node) != NODE_SIZE:
            raise ValueError("node cell is inconsistent")
    if buckets != reg.single_bucket \
            and _get_strict(mem.cells, buckets) != count * 8:
        raise ValueError("bucket array cell is inconsistent")
    destroyed = []
    node = reg.before_begin
    while not _is_null_qword(node):
        node = _addr(node, "node address")
        manager = _get_strict(mem, node + NODE_VALUE, FN_MANAGER)
        nxt = _get_strict(mem, node, NODE_NXT)
        name = StdString(mem, node + NODE_KEY).value()
        called = False
        if not _is_null_qword(manager):
            if not callable(manager):
                raise ValueError("node manager must be callable or None")
            manager(node + NODE_VALUE, node + NODE_VALUE, 3)
            called = True
        string_dispose(mem, node + NODE_KEY)
        mem.free(node, NODE_SIZE)
        destroyed.append((name, called))
        node = nxt
    # Bucket teardown: memset(buckets, 0, count * 8), zero the counters,
    # and free the bucket array unless it is the inline single bucket.
    count = _size(reg.bucket_count, "bucket count")
    buckets = _addr(reg.buckets, "buckets")
    mem.ops.append(("memset", buckets, count * 8))
    for addr in mem.fields:
        # The memset at 0x620a580 nulls every stored bucket slot.
        if (addr - buckets) & ((1 << 64) - 1) < count * 8:
            mem.fields[addr] = None
    reg._set(MAP_ELEMENT_COUNT, 0)
    reg._set(MAP_BEFORE_BEGIN, None)
    if buckets != reg.single_bucket:
        mem.free(buckets, count * 8)
    return destroyed
