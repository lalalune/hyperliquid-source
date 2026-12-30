"""Model of the node #115 fragmented range-tombstone cache destruction.

Faithful model of the behaviour pinned by
research/work-items/RE-001-tombstone-cache-destruction-115/ (RE-001):
the shared_ptr control-block dispose (0x5f061b0), the unique_ptr<List>
destructor (0x5f0b080), MemTable::~MemTable (0x5f10d40), the
AllocTracker / WriteBufferManager pair (0x605e8a0 / 0x605e860 /
0x606a890), the shared_ptr release chain (0x5f0a290), the
ConcurrentArena destructors (0x5f10180 / 0x5f10d00), the RB-tree erase
helpers (0x5f05b80 / 0x5f06770) and the FlushJobInfo destruction
(0x5ecd650).

All offsets, sizes and flag positions come from the packet's
records.json and the verbatim objdump excerpts. The model is a
state machine over the observable effects (which buffers are freed,
which flags are set, which callees run, in which order); it does not
re-implement the binary.
"""

CACHE_SIZE = 0xE8
CACHE_LIST_OFFSET = 0x38
CACHE_READY_FLAG_OFFSET = 0xB8
CACHE_INDEX_OFFSET = 0xC0
CACHE_END_OFFSET = 0xC8
CACHE_CLEANABLE_OFFSET = 0x98
CACHE_LIST_HEAD_OFFSET = 0x80
CACHE_TREE_OFFSET = 0x60
CACHE_CHAIN_OFFSET = 0xB0

ALLOC_TRACKER_DONE_OFFSET = 0x10
ALLOC_TRACKER_FREED_OFFSET = 0x11
ALLOC_TRACKER_AMOUNT_OFFSET = 0x08

WBM_FIRST_COUNTER_OFFSET = 0x10
WBM_SECOND_COUNTER_OFFSET = 0x18
WBM_CACHE_GATE_OFFSET = 0x20

ARENA_SIZE = 0x9B0
SKIPLIST_REP_SIZE = 0x58
FLUSH_JOB_INFO_SIZE = 0x340
CORE_LOCAL_ARRAY_OFFSET = 0xD10
MEMTABLE_CACHE_OFFSET = 0xCE0
MEMTABLE_FLUSH_JOB_INFO_OFFSET = 0xCD8

MEMTABLE_DTOR_ORDER = [
    "alloc_tracker_free_mem",
    "core_local_array_release",
    "cache_teardown",
    "flush_job_info_destroy",
    "free_c90_chain",
    "memset_c80_array",
    "free_c60",
    "destroy_c40_rwlock_vector",
    "dispose_bf8_bd0_strings",
    "free_ba8_b90_buffers",
    "destroy_b78_vector",
    "destroy_b60_vector",
    "destroy_b40_rbtree",
    "destroy_b18_vector",
    "dispose_ac0_aa0_strings",
    "rep_slot_88_calls",
    "concurrent_arena_destroy",
    "alloc_tracker_dtor",
]

SORT_DEPTH_LIMIT_FACTOR = 2  # introsort depth limit is 2*log2(n)

MASK64 = (1 << 64) - 1


def _qword(name, value):
    # Exact int only: an int subclass masks through its own
    # __and__, so a counter spelling 5 can read as the null qword
    # (skipping the atomic sub) and a depth n of 8 as empty.
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted slot.

    Construction validated the field once, but deleting it after
    construction used to crash the read path with AttributeError
    (sometimes after earlier phases had already mutated state)
    instead of the ValueError every other malformed shape gets.
    Only fields on the arm actually read go through here, so a
    deleted unread slot stays unread.
    """
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        raise ValueError("%s is missing field %s" % (label, name))
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # ``name in state`` / ``state[name]``, so the model read a
    # key that is not the documented field. Fields on arms that
    # never read them, and unrelated extra keys, stay unread.
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("%s is missing field %s" % (label, name))
    return state[name]


def _dword(name, value):
    if type(value) is not int:
        raise ValueError("%s is not a dword" % name)
    return value & 0xFFFFFFFF


def _byte_flag(name, value):
    # A flag byte: only the low byte decides. The model's own
    # stored flags are exact bools and stay accepted; any other
    # spelling must be an exact int, since an int subclass masks
    # through its own __and__ (256 reading as a set flag).
    if type(value) is bool:
        return value
    if type(value) is not int:
        raise ValueError("%s is not a flag byte" % name)
    return bool(value & 0xFF)


def _gate(value):
    # The cache gate at +0x20: a bool in the model, or a qword
    # pointer spelling (zero is no cache).
    if isinstance(value, bool):
        return value
    return _qword("cache gate", value) != 0


def _is_null_pointer(value):
    # 0x5f061c2 (test %r12,%r12), 0x605e86b / 0x605e8b1 (test %rdi,%rdi)
    # treat any pointer qword with low 64 bits zero as NULL.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def depth_limit(n):
    """libstdc++ __introsort_loop depth limit: 2 * floor(log2(n))."""
    n = _qword("n", n)
    if n <= 1:
        return -2 if n == 0 else 0
    return 2 * (n.bit_length() - 1)


def sort_index(entries):
    """The index sort: __introsort_loop then __insertion_sort.

    The binary sorts the index of (key, seq) pairs by key, then by
    sequence number; adjacent duplicates are removed afterwards by a
    std::unique-style scan (see dedup_sorted).
    """
    return sorted(entries, key=lambda e: (e[0], e[1]))


def dedup_sorted(entries):
    """std::unique-style adjacent scan over the sorted index."""
    out = []
    for e in entries:
        if not out or out[-1] != e:
            out.append(e)
    return out


class Cache:
    """A FragmentedRangeTombstoneListCache (0xe8 bytes)."""

    def __init__(self, entries=None, index=None, cleanable_head=None,
                 list_head=None, tree=None, chain=None, buffers=None):
        # entries=None models a null List* (control-block +0x38 is null):
        # the dispose returns without freeing anything.
        self.entries = None if entries is None else list(entries)
        self.index = list(index if index is not None
                          else (self.entries or []))
        self.flag_set = False
        self.cleanable_head = cleanable_head or []
        self.list_head = list_head or []
        self.tree = tree
        self.chain = chain or []
        self.buffers = dict(buffers or {})
        self.freed = False
        self.invoked = []

    def invoke_entry_dtor(self, entry):
        _field(self, "invoked", "cache").append(entry)


def dispose(cache, flag_set):
    """The 0x5f061b0 dispose. Returns the trace of observable steps."""
    trace = []
    if _is_null_pointer(_field(cache, "entries", "cache")):
        return ["return_null_list"]  # flag byte unread on this arm
    # Snapshot every slot this arm reads before mutating: a
    # deleted index/cleanable_head/invoked used to crash the
    # teardown after flag_set was cleared and the index replaced.
    cleanable_head = _field(cache, "cleanable_head", "cache")
    # The cleanable entries run midway through the teardown,
    # after the flag arm has replaced the index, invoked the
    # entry destructors and cleared the chain: a non-callable
    # entry (or a string/dict spelling iterated as entries)
    # crashed raw there and left a half-torn-down cache.
    # Validate the whole list before any phase mutates.
    if type(cleanable_head) not in (list, tuple) or \
            not all(callable(fn) for fn in cleanable_head):
        raise ValueError("cleanable head must be a list of callables")
    if _byte_flag("flag_set", flag_set):
        index = _field(cache, "index", "cache")
        _field(cache, "invoked", "cache")
        trace.append("sort_dedup_invoke")
        cache.flag_set = False
        cache.index = dedup_sorted(sort_index(index))
        for entry in cache.index:
            cache.invoke_entry_dtor(entry)
        cache.chain = []
        trace.append("chain_walked")
    else:
        trace.append("free_array")
    trace.append("free_index_array")
    trace.append("do_cleanup")
    for fn in cleanable_head:
        fn()
    trace.append("walk_0x80_list")
    cache.list_head = []
    trace.append("release_0x60_tree")
    cache.tree = None
    trace.append("free_buffers")
    cache.buffers = {}
    trace.append("delete_0xe8")
    cache.freed = True
    return trace


def unique_ptr_list_dtor(cache, flag_set):
    """The 0x5f0b080 unique_ptr<List> destructor.

    Structurally identical to dispose() except the owner-load offset
    (cache at owner +0x00 instead of control-block +0x38); the same
    flag-gated teardown runs.
    """
    return dispose(cache, flag_set)


class WriteBufferManager:
    """WriteBufferManager with +0x00 gate, +0x10 memory_used, +0x18 second, and +0x20 cache gate."""

    def __init__(self, first=0, second=0, has_cache=False, memory_used=None):
        self.first = first
        self.memory_used = first if memory_used is None else memory_used
        self.second = second
        self.has_cache = has_cache
        self.cache_freed = False
        self.stall_checked = False

    def free_mem(self, amount):
        """WriteBufferManager::FreeMem (0x606a890)."""
        if _gate(_field(self, "has_cache", "manager")):
            self.cache_freed = True
            self.stall_checked = True
            return "free_mem_with_cache"  # amount unread on this arm
        # 0x606a8b0..0x606a8b8: mov (%rdi),%rax; test %rax,%rax; je 0x606a8a4;
        # lock sub %rsi,0x10(%rdi) -- checks +0x00 gate, subtracts from +0x10.
        first = _qword("first counter",
                       _field(self, "first", "manager"))
        if first != 0:
            used = _qword("memory_used counter",
                          _field(self, "memory_used", "manager"))
            # Atomic sub at qword width; amount read only here.
            self.memory_used = (used - _qword("amount", amount)) & MASK64
        self.stall_checked = True
        return "atomic_sub_first"

    def done_allocating_amount(self, amount):
        """The 0x606a110 helper: atomic sub of the second counter."""
        if _qword("first counter",
                  _field(self, "first", "manager")) != 0:
            second = _qword("second counter",
                            _field(self, "second", "manager"))
            self.second = (second - _qword("amount", amount)) & MASK64
            return "atomic_sub_second"
        return "no_manager"  # amount/second unread on this arm


class AllocTracker:
    """AllocTracker with the +0x10 done and +0x11 freed flags."""

    def __init__(self, manager=None, amount=0):
        self.manager = manager
        self.amount = amount
        self.done = False
        self.freed = False

    def done_allocating(self):
        """AllocTracker::DoneAllocating (0x605e860)."""
        manager = _field(self, "manager", "tracker")
        if _is_null_pointer(manager):
            return "no_manager"
        if _byte_flag("done", _field(self, "done", "tracker")):
            return "already_done"
        if _qword("first counter",
                  _field(manager, "first", "manager")) != 0 \
                or _gate(_field(manager, "has_cache", "manager")):
            manager.done_allocating_amount(
                _field(self, "amount", "tracker"))
        self.done = True
        return "done"

    def free_mem(self):
        """AllocTracker::FreeMem (0x605e8a0)."""
        if not _byte_flag("done", _field(self, "done", "tracker")):
            self.done_allocating()
        manager = _field(self, "manager", "tracker")
        if _is_null_pointer(manager):
            return "no_manager"
        if _byte_flag("freed", _field(self, "freed", "tracker")):
            return "already_freed"
        if _qword("first counter",
                  _field(manager, "first", "manager")) != 0 \
                or _gate(_field(manager, "has_cache", "manager")):
            manager.free_mem(_field(self, "amount", "tracker"))
        self.freed = True
        return "freed"


class SharedPtrChain:
    """The shared_ptr release chain: array element -> inner dispose ->
    Cache control block -> Cache dispose -> List teardown."""

    def __init__(self, cache, use_count=1, weak_count=1):
        self.cache = cache
        self.use_count = use_count
        self.weak_count = weak_count
        self.destroyed = False

    def inner_dispose(self):
        """The 0x5f0a290 inner control-block dispose."""
        # Packed count halves are dwords (0x100000001 == (1, 1)).
        use = _dword("use_count",
                     _field(self, "use_count", "chain"))
        weak = _dword("weak_count",
                      _field(self, "weak_count", "chain"))
        if use == 0 and weak == 0:
            return "already_released"
        if use == 1:
            # Read the cache flag before mutating counts so a
            # deleted flag_set refuses cleanly with counts untouched.
            cache = _field(self, "cache", "chain")
            flag_set = _field(cache, "flag_set", "cache")
            if weak == 1:
                self.use_count = 0
                self.weak_count = 0
                trace = dispose(cache, flag_set=flag_set)
                self.destroyed = True
                return ["cache_dispose"] + trace + ["cache_destroy"]
            # 0x5f0a2ca: cmp $0x1,%eax; je 0x5f0a310 -> jmp 0x5d35070:
            # decrement use_count to 0, invoke _M_dispose, then reload
            # and decrement weak_count (+0x0c); destroy iff old weak == 1.
            self.use_count = 0
            self.weak_count = weak
            trace = dispose(cache, flag_set=flag_set)
            post_weak = _dword("weak_count", _field(self, "weak_count", "chain"))
            self.weak_count = (post_weak - 1) & 0xFFFFFFFF
            if post_weak == 1:
                self.destroyed = True
                return ["cache_dispose"] + trace + ["cache_destroy"]
            return ["cache_dispose"] + trace
        self.use_count = (use - 1) & 0xFFFFFFFF
        self.weak_count = weak
        return "decremented"


def rb_erase(nodes, node_size):
    """RB-tree erase (0x5f05b80 for 0x30-byte nodes, 0x5f06770 for
    0x60-byte nodes): recurse on the right child, dispose the value
    strings inline, delete the node, move to the left child."""
    # Only the two modelled helpers exist, for 0x30- and 0x60-byte
    # nodes: the size selects which helper's delete runs, so a
    # bool/string/float spelling or any other size is not a node
    # either helper frees. Refuse before the walk, so a refused
    # size erases nothing (an empty tree included).
    if type(node_size) is not int or node_size not in (0x30, 0x60):
        raise ValueError("node_size is not a modelled node size")
    # Validate the whole tree before freeing anything: a dict
    # subclass can spell children/id through its own get() that
    # it never held, a missing id crashed raw after the right
    # subtree was already walked, a non-dict node crashed raw on
    # .get, and a cycle recursed until RecursionError. Only
    # exact dicts with an id and exact-dict/None children, seen
    # once each, are nodes either helper frees.
    seen = set()
    stack = [nodes]
    while stack:
        node = stack.pop()
        if node is None:
            continue
        if type(node) is not dict or "id" not in node \
                or not set(node) <= {"id", "left", "right"}:
            raise ValueError("node is not a modelled RB node")
        if id(node) in seen:
            raise ValueError("RB tree node seen twice (cycle/shared)")
        seen.add(id(node))
        stack.append(node.get("right"))
        stack.append(node.get("left"))
    freed = []
    # Explicit stack instead of recursion: validation above
    # already walks iteratively, but the erase itself recursed
    # once per level, so a degenerate right (or left) chain a
    # few hundred nodes deep -- a shape validation accepts --
    # died with RecursionError after freeing only a prefix.
    # (node, expanded) keeps the order right subtree, node,
    # left subtree at any depth.
    stack = [(nodes, False)]
    while stack:
        node, expanded = stack.pop()
        if node is None:
            continue
        if expanded:
            freed.append(node["id"])
            stack.append((node.get("left"), False))
        else:
            stack.append((node, True))
            stack.append((node.get("right"), False))
    return freed


def destroy_flush_job_info(info):
    """The 0x5ecd650 unique_ptr<FlushJobInfo> destructor: 14 strings,
    two maps at +0x2d0/+0x300 (0x60-byte nodes), one vector at +0x328
    of 0x38-byte elements.

    ``strings`` and ``maps`` are given in member (ascending offset)
    order; members are destroyed in reverse: the +0x328 vector
    (elements first to last), the +0x300 then +0x2d0 map, the strings
    from +0x2a0 down to +0x8, then the 0x340-byte delete."""
    # Validate the whole shape before tracing: a non-dict info
    # crashed with a raw AttributeError, a str strings/maps was
    # iterated per character (disposing/erasing names that were
    # never modelled), a non-str item crashed with a raw
    # TypeError, and a str-subclass key was read as the
    # documented field. Missing fields keep their defaults,
    # extra keys stay unread, and vector_len keeps its qword
    # masking.
    if type(info) is not dict:
        raise ValueError("flush job info must be an exact dict")
    for field in ("strings", "maps", "vector_len"):
        if any(key == field and type(key) is not str for key in info):
            raise ValueError(
                "flush job info field %s must use an exact str key"
                % field)
    strings = info.get("strings", [])
    maps = info.get("maps", [])
    if type(strings) is not list or type(maps) is not list or any(
            type(name) is not str for name in strings + maps):
        raise ValueError(
            "flush job info strings/maps must be exact lists "
            "of exact str names")
    vector_len = _qword("vector_len", info.get("vector_len", 0))
    trace = []
    # 0x5ecd664..0x5ecd6bf: the +0x328 vector, elements ascending.
    for i in range(vector_len):
        trace.append("destroy_vector_element:%d" % i)
    # 0x5ecd6c4 (+0x300), then 0x5ecd730 (+0x2d0).
    for name in reversed(maps):
        trace.append("erase_map:" + name)
    # 0x5ecd798 (+0x2a0) down to 0x5ecd956 (+0x8).
    for name in reversed(strings):
        trace.append("dispose_string:" + name)
    trace.append("delete_0x340")
    return trace


def memtable_dtor_order():
    """The MemTable::~MemTable member-destruction order (0x5f10d40)."""
    return list(MEMTABLE_DTOR_ORDER)


def concurrent_arena_d1(arena):
    """ConcurrentArena D1 (0x5f10180): install the Arena vtable, call
    Arena::~Arena(this+0x60), operator delete[] on *(this+0x48)."""
    # The arena is the documented plain dict holding the blocks
    # pointer at +0x48: a non-dict crashes raw on .get, a dict
    # subclass spells the pointer through its own get, a missing
    # blocks field silently skips the delete[], and a bool/float/
    # string spelling (False/0/"" included) is not the pointer
    # operator delete[] receives. None and the null qword skip it.
    if type(arena) is not dict or any(
            type(key) is not str for key in arena) or \
            set(arena) != {"blocks"}:
        raise ValueError("arena must be an exact dict with a blocks field")
    blocks = arena["blocks"]
    trace = ["install_arena_vtable", "arena_dtor"]
    if blocks is not None and _qword("blocks", blocks) != 0:
        trace.append("delete_array_blocks")
    return trace


def concurrent_arena_d0(arena):
    """ConcurrentArena D0 (0x5f10d00): D1, then operator delete this
    with size 0x9b0."""
    return concurrent_arena_d1(arena) + ["delete_0x9b0"]
