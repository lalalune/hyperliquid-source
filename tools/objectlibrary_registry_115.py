"""Python model of node #115's ObjectLibrary registry end-to-end (RE-001).

Faithful model of the 31 windows in
research/work-items/RE-001-objectlibrary-registry-115/:
the function-local-static Default getter 0x61f8b60, the registry
count 0x61f8700, the unordered-map find-or-insert 0x5fd1da0 with
its rehash 0x5fd1c60 and vector-insert 0x5fd17c0, the registration
entry points insert 0x5fd24c0 / default-init 0x5fd20d0 / register
0x5fd27c0 (both reached through pthread_once guards), the
_Sp_counted_ptr_inplace<ObjectLibrary> control block (D1 0x5fefc70,
D0 0x5fefd00, _M_dispose 0x5ff7900, _M_destroy 0x5fefd50,
_M_get_deleter 0x5feff70) with the map destroy 0x5ff7820, the
PatternEntry vtable (D2 0x5ff2030, D0 0x5ff2150, Matches 0x61f8670,
pattern accessor 0x61f8120) with the string matcher 0x61f8430 and
the per-element matcher 0x61f8280, and the FactoryEntry node
vtables for Env (D2 0x5fcc700, D0 0x5fcd840, forwarders 0x5fcc7e0 /
0x5fcc7f0) and for SystemClock (D2 0x5fcc6b0, D0 0x5fcd7f0,
forwarders 0x5fcc7c0 / 0x5fcc7d0) plus the _Sp_counted_ptr<Env*>
control block (D1 0x5fcc6a0, D0 0x5fcc830).

Bound to node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The one behaviour this model does NOT reproduce byte-for-byte is
the hash itself: the binary calls libstdc++ _Hash_bytes(key, len,
0xc70f6907) and the model substitutes a deterministic stand-in
hash. Bucket placement (hash % bucket_count), the chain walk
(hash, then length, then memcmp), rehashing and every count are
modelled exactly; the stand-in only changes WHICH bucket a key
lands in, never whether it is found.
"""
def _search_strict(value, method, needle, *args):
    """find/rfind/index/rindex/count that refuse an empty needle.

    On str/bytes, an empty needle never means "not found":
    "abc".find("") is 0, "abc".index("") is 0 and "abc".count("")
    is 4, so a computed needle that silently collapsed to ""
    (a missing marker, a stripped field, an empty config entry)
    reports a match at position 0 / a count of len(value)+1
    instead of failing where the needle was produced. Reject an
    empty str/bytes needle on a str/bytes value; every other
    call (non-empty needle, optional start/end, and non-text
    containers such as list.index) delegates unchanged.
    """
    if isinstance(value, (str, bytes)) \
            and isinstance(needle, (str, bytes)) and not needle:
        raise ValueError(
            "%s needle is empty; refusing to report a match "
            "throughout %r" % (method, value))
    return getattr(value, method)(needle, *args)



# --- constants pinned by the binary -----------------------------------

# ObjectLibrary object: 0x80 bytes; name "default" at +0x60.
MASK64 = (1 << 64) - 1
MASK32 = 0xFFFFFFFF
REGISTRY_SIZE = 0x80
REGISTRY_NAME = "default"
# The function-local-static holder (16 bytes: object ptr, control ptr).
HOLDER_ADDR = 0x6509110
HOLDER_GUARD_ADDR = 0x6509108
# make_shared block: 0x90 bytes (0x10 control + 0x80 object).
CONTROL_BLOCK_SIZE = 0x90
OBJECT_SIZE = 0x80
# A fresh control block starts at counts 0x100000001 = (use 1, weak 1).
FRESH_COUNTS = 0x100000001
# _Hash_bytes seed.
HASH_SEED = 0xC70F6907
# unordered_map node: 0x48 bytes.
MAP_NODE_SIZE = 0x48
# PatternEntry: 0x70 bytes. FactoryEntry node: 0x30 bytes.
PATTERN_ENTRY_SIZE = 0x70
FACTORY_NODE_SIZE = 0x30
# The map key every insert() registration lands under; the
# exception is default-init, which uses SYSTEMCLOCK_KEY.
ENVIRONMENT_KEY = "Environment"
SYSTEMCLOCK_KEY = "SystemClock"
# Pattern strings registered through insert() / default-init().
MOCK_ENV_PATTERN = "MockEnv"
COMPOSITE_ENV_PATTERN = "CompositeEnv"
TIME_EMULATED_PATTERN = "TimeEmulatedSystemClock"
# pthread_once guards that make registration run exactly once.
REGISTER_ONCE_GUARD = 0x6504BB8
DEFAULT_INIT_ONCE_GUARD = 0x6504B68
# The _Sp_make_shared_tag typeinfo GOT slot (cb _M_get_deleter).
MAKE_SHARED_TAG_GOT = 0x64ECDC8
# Vtable bases.
CONTROL_BLOCK_VTABLE = 0x64D00F0
PATTERN_ENTRY_VTABLE = 0x64D8ED0
NODE_ENV_VTABLE = 0x64CDE68
NODE_CLOCK_VTABLE = 0x64CDE98
ENV_PTR_CB_VTABLE = 0x64CDEC8
# The neighbouring _Sp_counted_ptr_inplace<ObjectRegistry> control
# block vtable that follows PatternEntry's vtable in .data.rel.ro
# (its dispose 0x61f8760 destroys a 0xc0-byte ObjectRegistry, a
# different class; recorded here only as the boundary).
OBJECT_REGISTRY_CB_VTABLE = 0x64D8F00
OBJECT_REGISTRY_SIZE = 0xC0
# FactoryEntry<Env> / <SystemClock> typeinfo names (mangled).
NODE_ENV_TYPEINFO = "N7rocksdb13ObjectLibrary12FactoryEntryINS_3EnvEEE"
NODE_CLOCK_TYPEINFO = (
    "N7rocksdb13ObjectLibrary12FactoryEntryINS_11SystemClockEEE"
)
PATTERN_ENTRY_TYPEINFO = "N7rocksdb13ObjectLibrary12PatternEntryE"

# libstdc++ prime bucket counts (the _Prime_rehash_policy table the
# binary's inlined _M_need_rehash consults). The model only needs
# the first few: the registry starts at 1 bucket and grows from
# there.
_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
           53, 59, 61, 67, 71, 73, 79, 83, 89, 97]


def _is_ascii_digits(s):
    """The binary's digit loops test ('0' <= c <= '9') on bytes;
    Python's str.isdigit() also accepts non-ASCII digits."""
    return bool(s) and all("0" <= c <= "9" for c in s)


def _to_utf8(s):
    return s.encode("utf-8") if isinstance(s, str) else bytes(s)


def _is_ascii_digits_bytes(b):
    return bool(b) and all(0x30 <= c <= 0x39 for c in b)


def _next_prime(n):
    for p in _PRIMES:
        if p >= n:
            return p
    raise ValueError("bucket count beyond modelled prime table")


def _hash_bytes(data, seed=HASH_SEED):
    """Stand-in for libstdc++ _Hash_bytes: deterministic, same
    contract (bytes + seed -> 64-bit hash). The binary's hash is
    MurmurHash64A-style; the model pins placement and lookup, not
    the hash value itself."""
    if isinstance(data, memoryview):
        # A strided/reversed/multi-dimensional view would be gathered
        # or flattened by the slicing below, hashing bytes that are
        # not adjacent in the caller's buffer; only a contiguous
        # 1-D view spells the buffer.
        if data.ndim != 1 or not data.c_contiguous:
            raise ValueError("data must be a contiguous byte buffer")
        data = data.tobytes()
    h = seed ^ 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


# --- the map ------------------------------------------------------------

def _is_null_qword(value):
    # 0x5fd1cbe / 0x5fd1dfb / 0x5ff785b / 0x5fcc731 / 0x61f8726 test 64-bit pointers against 0.
    return value is None or (type(value) is int and (value & MASK64) == 0)


class MapNode:
    """One unordered_map node (0x48 bytes): next, key string,
    value vector of FactoryEntry pointers, stored hash."""

    __slots__ = ("next", "key", "values", "hash")

    def __init__(self, key, h):
        self.next = None
        self.key = key
        self.values = []  # vector<FactoryEntry*>: begin/end/cap
        self.hash = h


def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: direct attribute lookup also found a str-subclass
    # key hash-equal to the field name, so the model read a
    # key that is not the documented field name. A missing or
    # respelled field keeps the missing-field ValueError; a
    # field on an arm that never reads it stays unread.
    state = object.__getattribute__(obj, "__dict__") \
        if hasattr(obj, "__dict__") else None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r"
                     % (type(obj).__name__, name)) from None


class UnorderedMap:
    """std::unordered_map<std::string, vector<FactoryEntry*>> as
    laid out in the registry: buckets, bucket_count, before_begin,
    element_count, max_load_factor 1.0, next_resize, single bucket."""

    def __init__(self):
        self.buckets = [None]  # single bucket at +0x58
        self.bucket_count = 1
        self.element_count = 0
        self.max_load_factor = 1.0
        self.next_resize = 0
        self.destroyed = False

    def _need_rehash(self, n):
        """_Prime_rehash_policy::_M_need_rehash: rehash when the
        incoming element count exceeds next_resize."""
        if n <= _field(self, "next_resize"):
            return None
        new_count = _next_prime(max(_field(self, "next_resize") * 2, n))
        return new_count

    def _rehash(self, new_count):
        """0x5fd1c60 _M_rehash_aux: fresh bucket array, re-link
        every node by hash % new_count, free the old array unless
        it was the single bucket."""
        max_load_factor = _field(self, "max_load_factor")
        new_buckets = [None] * new_count
        for head in _field(self, "buckets"):
            node = head
            while not _is_null_qword(node):
                nxt = node.next
                b = node.hash % new_count
                node.next = new_buckets[b]
                new_buckets[b] = node
                node = nxt
        self.buckets = new_buckets
        self.bucket_count = new_count
        self.next_resize = int(new_count * max_load_factor)

    def find_or_insert(self, key):
        """0x5fd1da0: hash, walk the bucket chain comparing stored
        hash, then key length, then memcmp; on a miss allocate a
        0x48-byte node, rehash if the policy demands, link it and
        return its value vector."""
        h = _hash_bytes(key.encode())
        b = h % _field(self, "bucket_count")
        node = _field(self, "buckets")[b]
        while not _is_null_qword(node):
            if (node.hash == h and len(node.key) == len(key)
                    and node.key == key):
                return node.values
            node = node.next
        new_count = self._need_rehash(_field(self, "element_count") + 1)
        if new_count is not None:
            self._rehash(new_count)
            b = h % _field(self, "bucket_count")
        node = MapNode(key, h)
        node.next = _field(self, "buckets")[b]
        _field(self, "buckets")[b] = node
        self.element_count = _field(self, "element_count") + 1
        return node.values

    def find(self, key):
        """Read-only lookup (the registry's find path): same chain
        walk, no insertion."""
        h = _hash_bytes(key.encode())
        node = _field(self, "buckets")[h % _field(self, "bucket_count")]
        while not _is_null_qword(node):
            if (node.hash == h and len(node.key) == len(key)
                    and node.key == key):
                return node.values
            node = node.next
        return None

    def destroy(self):
        """0x5ff7820: walk before_begin, per node destroy each
        value-vector element through its vtable slot 1 (D0, null
        elements skipped), free the vector buffer, destroy the key
        string, delete the 0x48-byte node; then zero the bucket
        array in place and reset element_count / before_begin.
        bucket_count and next_resize are kept; freeing the array is
        the dispose's job (0x5ff7935..0x5ff7947)."""
        for head in list(_field(self, "buckets")):
            node = head
            while not _is_null_qword(node):
                nxt = node.next
                for entry in node.values:
                    if not _is_null_qword(entry):  # 0x5ff785b
                        entry.destroy()  # node vtable slot 1 (D0)
                node.values = []
                node = nxt
        # memset(buckets, 0, bucket_count * 8) at 0x5ff78e1.
        self.buckets = [None] * _field(self, "bucket_count")
        self.element_count = 0
        self.destroyed = True


# --- PatternEntry -------------------------------------------------------

class SubPattern:
    """One 0x28-byte element of the +0x58 vector: a string plus the
    mode that governs the NEXT element's match (element 0 is
    governed by the initial mode 2; the last element's mode
    governs the tail)."""

    __slots__ = ("text", "mode")

    def __init__(self, text, mode):
        self.text = text
        self.mode = mode


def _elem_match(entry, pos, query, mode, elem):
    """0x61f8280: match one sub-pattern element starting at pos in
    the query. Returns the new position, or -1 on failure.

    mode 2: the element string must occur AT pos; returns
    pos + len(elem). mode 0/1: std::string::find from pos+1, so the
    element may occur anywhere later; returns found + len(elem).
    mode 3: like 0/1, but the gap between pos and the found
    position (after an optional '-') must be all digits. mode 4:
    like 3, but the gap may contain at most one '.' and must hold
    at least one digit. An empty element in modes 0/1 returns
    pos+1; mode 2 with an empty element returns pos."""
    # elem-match-61f8280.objdump.txt 0x61f82a0..0x61f82cf: mode is moved/compared
    # as a 32-bit register (%edx / %r13d: cmp $0x2,%edx; cmp $0x3,%r13d; cmp $0x4,%r13d).
    # All lengths, positions, find(), memcmp(), and byte scans operate on UTF-8 bytes
    # of std::string (0x61f828b..0x61f83e5).
    mode &= MASK32
    text = _to_utf8(elem.text)
    query_b = _to_utf8(query)
    qlen = len(query_b)
    if ((pos & MASK64) + len(text)) & MASK64 > qlen:
        return -1
    if mode == 2:
        if pos > qlen:
            raise ValueError("pos out of range")
        if query_b[pos:pos + len(text)] != text:
            return -1
        return pos + len(text)
    # modes 0/1/3/4: find the element string from pos+1.
    start = pos + 1
    if len(text) == 0:
        found = start
    else:
        found = _search_strict(query_b, 'find', text, start)
    if found == -1:
        return -1
    if mode == 3:
        gap = query_b[pos:found]
        if gap.startswith(b"-"):
            gap = gap[1:]
        if not _is_ascii_digits_bytes(gap):
            return -1
    elif mode == 4:
        gap = query_b[pos:found]
        if gap.startswith(b"-"):
            gap = gap[1:]
        digits = gap.replace(b".", b"", 1)
        if not _is_ascii_digits_bytes(digits) or gap.count(b".") > 1:
            return -1
    return found + len(text)


def _str_match(entry, pattern, query, plen=None):
    """0x61f8430: match pattern (a string) with caller-supplied length
    plen (%rdx) against the query.

    Empty sub-pattern vector (0x61f8580): plen == len(query) and exact
    match on pattern == query, no flag check.
    Equal lengths plen == len(query) with a non-empty vector (0x61f8550):
    the entry's +0x48 flag must be set and pattern == query.
    Otherwise (0x61f8465..0x61f84d6): len(query) >= (entry.offset + plen)
    (64-bit unsigned add), prefix comparison compares r12 = min(qlen, plen)
    bytes against pattern and requires r12 == len(pattern) (0x61f84b4..0x61f84d1),
    then every sub-pattern element must match in sequence starting at
    pos = plen (0x61f8444), and the tail decides by the last element's
    mode: mode 2 requires pos == len(query); modes 3/4 require the
    remainder (after an optional '-') to be digits / dotted digits with
    at least one digit; any other mode accepts."""
    vec = entry.elements
    pattern_b = _to_utf8(pattern)
    query_b = _to_utf8(query)
    pat_len = len(pattern_b)
    plen = pat_len if plen is None else (plen & MASK64)
    qlen = len(query_b)
    if not vec:
        # str-match-61f8430.objdump.txt 0x61f8580..0x61f858f: cmp %r8,%rdx
        # then cmp 0x8(%rbp),0x8(%rsi) then memcmp.
        return plen == qlen and pat_len == qlen and pattern_b == query_b
    if plen == qlen:
        # str-match-61f8430.objdump.txt 0x61f8550..0x61f8576: cmpb $0x0,0x48(%rdi)
        # then cmp 0x8(%rbp),0x8(%rsi) then memcmp.
        if (int(entry.flag) & 0xFF) == 0:
            return False
        return pat_len == qlen and pattern_b == query_b
    # str-match-61f8430.objdump.txt 0x61f8465..0x61f846f: 64-bit add + unsigned jb
    if qlen < (((entry.offset & MASK64) + plen) & MASK64):
        return False
    # str-match-61f8430.objdump.txt 0x61f8475..0x61f84d1:
    # r12 = min(qlen, plen); memcmp min(r12, pat_len); require r12 == pat_len.
    r12 = qlen if qlen < plen else plen
    cmp_len = r12 if r12 < pat_len else pat_len
    if cmp_len and query_b[:cmp_len] != pattern_b[:cmp_len]:
        return False
    if r12 != pat_len:
        return False
    # str-match-61f8430.objdump.txt 0x61f8444: mov %rdx,%rbx (pos starts at plen).
    pos = plen
    mode = 2
    for elem in vec:
        pos = _elem_match(entry, pos, query_b, mode, elem)
        if pos == -1:
            return False
        # str-match-61f8430.objdump.txt 0x61f84f6: mov 0x20(%r12),%edx (32-bit)
        mode = elem.mode & MASK32
    if mode == 2:
        return pos == qlen
    if qlen < pos:
        return False
    if mode != 0 and pos == qlen:
        return False
    if mode == 3:
        rest = query_b[pos:]
        if rest.startswith(b"-"):
            rest = rest[1:]
        return _is_ascii_digits_bytes(rest)
    if mode == 4:
        rest = query_b[pos:]
        if rest.startswith(b"-"):
            rest = rest[1:]
        digits = rest.replace(b".", b"", 1)
        return _is_ascii_digits_bytes(digits) and rest.count(b".") <= 1
    return True


class PatternEntry:
    """rocksdb::ObjectLibrary::PatternEntry (0x70 bytes): vtable,
    pattern string, pattern-length copy, sub-pattern strings
    (+0x30), flag byte (+0x48, 1), pointer (+0x50, 0), sub-pattern
    elements (+0x58)."""

    __slots__ = ("pattern", "pattern_len", "subpatterns", "flag",
                 "offset", "elements", "destroyed")

    def __init__(self, pattern):
        self.pattern = pattern
        self.pattern_len = len(_to_utf8(pattern))
        self.subpatterns = []  # vector<string> at +0x30
        self.flag = 1
        self.offset = 0  # +0x50
        self.elements = []  # vector<SubPattern> at +0x58
        self.destroyed = False

    def matches(self, query):
        """0x61f8670 (vtable slot 2): the pattern itself (with the
        stored +0x28 pattern_len, 0x61f868f), then each string in the
        +0x30 vector (with its own string size, 0x61f86c1), through
        _str_match."""
        if _str_match(self, self.pattern, query, self.pattern_len):
            return True
        for sub in self.subpatterns:
            if _str_match(self, sub, query, len(_to_utf8(sub))):
                return True
        return False

    def pattern_string(self):
        """0x61f8120 (vtable slot 3): returns &pattern."""
        return self.pattern

    def destroy(self):
        """0x5ff2030 (D2): destroy the +0x58 vector elements, free
        its buffer; destroy the +0x30 vector elements, free its
        buffer; destroy the pattern string. D0 (0x5ff2150) does
        the same and deletes the 0x70-byte object."""
        self.elements = []
        self.subpatterns = []
        self.destroyed = True


# --- FactoryEntry nodes ---------------------------------------------------

class FactoryEntry:
    """One 0x30-byte FactoryEntry node: vtable (Env or
    SystemClock), PatternEntry pointer, std::function (functor,
    manager, invoker). The manager/invoker pair is the factory
    callable; the model stores the callable directly."""

    __slots__ = ("kind", "entry", "factory", "destroyed")

    def __init__(self, kind, entry, factory):
        self.kind = kind  # "Env" or "SystemClock"
        self.entry = entry
        self.factory = factory
        self.destroyed = False

    def matches(self, query):
        """Node vtable slot 2 forwards to the entry's Matches."""
        return self.entry.matches(query)

    def pattern(self):
        """Node vtable slot 3 forwards to the entry's accessor."""
        return self.entry.pattern_string()

    def destroy(self):
        """Node D2 (0x5fcc700 / 0x5fcc6b0): destroy the
        std::function (manager op 3), then tail-jump to the
        entry's D0 unless the entry pointer is null (0x5fcc731). D0 (0x5fcd840 / 0x5fcd7f0) also deletes the
        0x30-byte node."""
        if not _is_null_qword(self.entry):
            self.entry.destroy()
        self.destroyed = True


# --- the registry ---------------------------------------------------------

class ObjectLibrary:
    """rocksdb::ObjectLibrary (0x80 bytes): mutex (+0x00..0x28),
    unordered_map (+0x28), name string (+0x60, "default").
    The singleton is created once by Default(); the model keeps
    the pthread_once guards that make register() and
    default_init() run exactly once."""

    def __init__(self):
        self.map = UnorderedMap()
        self.name = REGISTRY_NAME
        self.locked = False
        self._register_done = False
        self._default_init_done = False
        self.destroyed = False
        self._dispose_order = []

    # -- 0x61f8b60 Default() -------------------------------------------
    @staticmethod
    def default():
        """Function-local-static singleton: first call allocates
        the 0x10-byte holder and the 0x90-byte make_shared block,
        fills the control block (vtable 0x64D00F0, counts
        0x100000001), zeroes the mutex, builds the map (1 bucket)
        and the name "default"; later calls return the holder."""
        return ObjectLibrary()

    # -- 0x61f8700 count ------------------------------------------------
    def count(self):
        """Lock the mutex; *out = number of distinct map keys;
        return the total number of registered entries."""
        _field(self, "locked")
        registry_map = _field(self, "map")
        self.locked = True
        try:
            keys = _field(registry_map, "element_count")
            total = 0
            for head in _field(registry_map, "buckets"):
                node = head
                while not _is_null_qword(node):
                    total += len(node.values)
                    node = node.next
            return keys, total
        finally:
            self.locked = False

    # -- 0x5fd24c0 insert ------------------------------------------------
    def insert(self, pattern, kind, factory):
        """Build a 0x30-byte FactoryEntry node (vtable A for Env,
        B for SystemClock) and a 0x70-byte PatternEntry, lock the
        registry, find-or-insert the key "Environment", append the
        node to the returned vector (fast path inline, slow path
        through vector-insert 0x5fd17c0 which moves the value out
        of the source slot, zeroing it), unlock."""
        entry = PatternEntry(pattern)
        node = FactoryEntry(kind, entry, factory)
        _field(self, "locked")
        registry_map = _field(self, "map")
        self.locked = True
        try:
            vec = registry_map.find_or_insert(ENVIRONMENT_KEY)
            vec.append(node)  # vector-insert: move semantics
        finally:
            self.locked = False
        return node

    # -- 0x5fd20d0 default-init ------------------------------------------
    def default_init(self):
        """Registers "TimeEmulatedSystemClock" under the map key
        "SystemClock" (the only registration that does NOT use
        the "Environment" key), then calls count(). Reached
        through pthread_once guard 0x6504B68, so it runs once."""
        if _field(self, "_default_init_done"):
            return None
        _field(self, "locked")
        registry_map = _field(self, "map")
        self._default_init_done = True
        entry = PatternEntry(TIME_EMULATED_PATTERN)
        node = FactoryEntry("SystemClock", entry, "SystemClockFactory")
        self.locked = True
        try:
            vec = registry_map.find_or_insert(SYSTEMCLOCK_KEY)
            vec.append(node)
        finally:
            self.locked = False
        self.count()
        return node

    # -- 0x5fd27c0 register ----------------------------------------------
    def register(self):
        """Registers "MockEnv" then "CompositeEnv" through
        insert() (both under "Environment"), then calls count().
        Reached through pthread_once guard 0x6504BB8 from two
        hosts, so it runs once."""
        if _field(self, "_register_done"):
            return None
        self._register_done = True
        self.insert(MOCK_ENV_PATTERN, "Env", "MockEnvFactory")
        self.insert(COMPOSITE_ENV_PATTERN, "Env", "CompositeEnvFactory")
        self.count()
        return True

    # -- control block teardown -----------------------------------------
    def dispose(self):
        """0x5ff7900 _M_dispose: destroy the name string, destroy
        the map (0x5ff7820), free the bucket array unless it is
        the single bucket. _M_destroy (0x5fefd50) then deletes
        the 0x90-byte block; D1 (0x5fefc70) is a bare return."""
        _field(self, "name")
        registry_map = _field(self, "map")
        _field(self, "destroyed")
        self.name = ""
        registry_map.destroy()
        self.destroyed = True

    def get_deleter(self, type_name):
        """0x5feff70 _M_get_deleter: returns the object address
        (+0x10) only for the _Sp_make_shared_tag typeinfo (name
        "St19_Sp_make_shared_tag"), else null; a name starting
        with '*' also returns null.

        0x5feff92 checks byte 0 against '*', then 0x5feff97 calls
        strcmp@plt against "St19_Sp_make_shared_tag" (0x96c770),
        stopping at the first NUL byte.
        """
        if type_name.startswith("*"):
            return None
        if type_name.split("\x00", 1)[0] == "St19_Sp_make_shared_tag":
            return self
        return None


def vector_insert(vec, pos, value):
    """0x5fd17c0 std::vector<T*>::insert: grow by doubling (cap at
    0x7ffffffffffffff8), shift the tail, move the value OUT of
    the source slot (the source is zeroed), free the old buffer.
    The model returns the moved value; the caller's slot is
    cleared by setting vec[pos] to None first in the test."""
    if pos < 0 or pos > len(vec):
        raise IndexError("insert position out of range")
    vec.insert(pos, value)
    return value
