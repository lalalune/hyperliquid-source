"""Python model of node #115's cached ZSTD decompress context
(rocksdb::CompressionContextCache::GetCachedZSTDUncompressData).

RE-001 work item; see research/work-items/RE-001-zstd-decompress-cache-115/
for the evidence packet. The model reproduces the binary behaviour
exactly as the excerpts show it; nothing here is an implementation
claim about the upstream reconstruction.

Layout
------
Table T (16 bytes, function-local static at 0x6508900, built once by
the getter 0x61c2120 via the static init 0x61c20d0 and the table ctor
0x61c1f30):
  T+0x0: entries pointer (array base; count stored at base-8)
  T+0x8: shift (dword)
Array: operator new[](count * 64 + 8); [count:8][entries: count * 64].
Each 64-byte entry: +0x0 object pointer (null until claimed),
+0x8 marker (-1 while the slot owns its object), +0x10 claim word
(the entry address itself while unclaimed, 0 once claimed).

Claim (0x61c1e10): pick the shard by CPUID (0x60d5cd0) or, when the
picker returns -1, by advancing the per-thread LCG seed (0x61c4080)
once; entry = base + index * 64; lock cmpxchg(entry+0x10,
expect=entry, new=0). First claimer wins the shared slot (lazy
ZSTD_createDCtx into the slot when empty); every later claimer of
the same slot gets a fresh private DCtx with index -1.

Create (0x628c0b0, ZSTD_createDCtx): malloc(0x176f8) + field init +
CPU feature probe. Free (0x628c1e0, ZSTD_freeDCtx) is by contract.
Teardown (0x61c1d60, __cxa_atexit): free owned slot objects, delete[]
the array, delete the 16-byte table.
"""

# ---------------------------------------------------------------------------
# Constants pinned by the excerpts.
# ---------------------------------------------------------------------------

ENTRY_SIZE = 0x40
TABLE_ALLOC_OVERHEAD = 0x8
DCTX_SIZE = 0x176F8
MARKER_OWNED = -1
MARKER_OWNED_QWORD = (1 << 64) - 1
KIND_ZSTD = 7
FACTORY_VTABLE = 0x64D7438 + 0x10
SEED_MULTIPLIER = 0x41A7
SEED_MODULUS = 0x7FFFFFFF


def _dword(value):
    # CPUID registers, the seed word and the shift field are
    # dwords, read exactly: bool/float spellings never alias.
    if type(value) is not int:
        raise ValueError("dword field must be an exact integer")
    return value & 0xFFFFFFFF


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & ((1 << 64) - 1)


def _is_null_pointer(value):
    # 0x61c1e6d (test %rax,%rax) and 0x61c1d9d (test %rdi,%rdi) treat any
    # pointer qword whose low 64 bits are zero as NULL.
    return value is None or (type(value) is int
                             and (value & 0xFFFFFFFFFFFFFFFF) == 0)


def _s32(value):
    value = _dword(value)
    if isinstance(value, int) and value >= 1 << 31:
        return value - (1 << 32)
    return value


def mersenne_step(seed):
    """One 0x41a7 multiply mod (2**31 - 1), exactly as the binary does it.

    v = seed * 0x41a7; folded = (v & 0x7fffffff) + (v >> 31); when the
    32-bit sum overflows into bit 31, subtract 0x7fffffff once (the
    cmovs after the add, whose flags come from the add because lea
    does not touch flags). The result is the true modulus except that
    a true 0 is represented as 0x7fffffff. Same step as open PR #3613.
    """
    v = _dword(seed) * 0x41A7
    folded = (v & 0x7FFFFFFF) + (v >> 31)
    folded &= 0xFFFFFFFF
    if folded & 0x80000000:
        folded = (folded - 0x7FFFFFFF) & 0xFFFFFFFF
    return folded


def cpuid_picker(max_leaf, leaf1_ebx):
    """0x60d5cd0: cpuid leaf 0; -1 when no leaf 1 exists, else EBX>>24."""
    if _dword(max_leaf) == 0:
        return -1
    return (_dword(leaf1_ebx) >> 24) & 0xFF


# ---------------------------------------------------------------------------
# Table construction (0x61c1f30).
# ---------------------------------------------------------------------------

def table_params(ncpu):
    """(shift, count, alloc_bytes) for the shard table.

    ncpu <= 8: shift 3, count 8, alloc 0x208. Otherwise the smallest
    e >= 4 with (1 << e) >= ncpu. ValueError marks a nonterminating
    native shift loop, before the allocation is reached.
    """
    # hardware_concurrency returns eax. Both comparisons use signed
    # dwords (0x61c1f54 and 0x61c1f6b). The shift masks cl to five bits.
    ncpu = _s32(ncpu)
    if ncpu > 1 << 30:
        raise ValueError("no terminating signed dword shard shift")
    if ncpu <= 8:
        shift, count = 3, 8
    else:
        shift = 4
        while (1 << shift) < ncpu:
            shift += 1
        count = 1 << shift
    return shift, count, count * ENTRY_SIZE + TABLE_ALLOC_OVERHEAD


_MISSING = object()


class Entry:
    """One 64-byte shard entry; `claim` is this entry while unclaimed."""

    __slots__ = ("obj", "marker", "claim")

    def __init__(self):
        self.obj = None
        self.marker = MARKER_OWNED
        self.claim = self


class Table:
    """The shard table T: entries + shift."""

    def __init__(self, ncpu):
        self.shift, self.count, self.alloc_bytes = table_params(ncpu)
        self.entries = [Entry() for _ in range(self.count)]
        self.alive = True

    @property
    def mask(self):
        return (1 << self.shift) - 1


def build_table(ncpu):
    """0x61c1f30: allocate and initialise the shard table."""
    return Table(ncpu)



def _slot_missing(entry, name):
    # A deleted __slots__ field spelled through a class attribute
    # was found by getattr; only the slot descriptor itself
    # reports whether the entry stores the field.
    descriptor = vars(Entry).get(name)
    if type(descriptor).__name__ != "member_descriptor":
        return True
    try:
        descriptor.__get__(entry)
    except AttributeError:
        return True
    return False


def _validate_table(table, allow_dead=False):
    # The table/entry shapes build_table constructs: an exact Table
    # whose shift/count/alloc agree (count == 1 << shift), an exact
    # entries list of exact Entry objects, an exact-int marker (the
    # -1 ownership word -- a float -1.0 must not alias it in
    # teardown's equality), and a claim word that is the entry
    # itself or None. Duck-typed tables/entries and respelled
    # containers are not shapes the native table ever has.
    # A field deleted after construction used to crash here (or,
    # for entry.obj, inside claim() after the claim word had
    # already moved) with AttributeError instead of the
    # ValueError every other malformed shape gets.
    if type(table) is Table:
        state = object.__getattribute__(table, "__dict__")
        for name in ("shift", "count", "alloc_bytes", "entries",
                     "alive"):
            # Exact str key only: `name not in state` also found
            # a str-subclass key hash/eq-matching the field name,
            # and the direct reads below then spelled shift/count/
            # entries/alive from a key nobody stored.
            if type(state) is not dict or not any(
                    type(key) is str and key == name for key in state):
                raise ValueError("table is missing field %r" % name)
    if type(table) is not Table or type(table.alive) is not bool:
        raise ValueError("table must be an exact Table with exact alive")
    if type(table.shift) is not int or type(table.count) is not int \
            or type(table.alloc_bytes) is not int \
            or not 3 <= table.shift <= 30 \
            or table.count != 1 << table.shift \
            or table.alloc_bytes != table.count * ENTRY_SIZE \
            + TABLE_ALLOC_OVERHEAD:
        raise ValueError("table shift/count/alloc must agree exactly")
    if type(table.entries) is not list:
        raise ValueError("table entries must be an exact list")
    if not table.alive:
        if not allow_dead or table.entries:
            raise ValueError("table is torn down")
        return table
    if len(table.entries) != table.count:
        raise ValueError("table entries must number count")
    for entry in table.entries:
        if type(entry) is Entry and any(
                type(vars(Entry).get(name)) is not type(_MISSING)
                and _slot_missing(entry, name)
                for name in ("obj", "marker", "claim")):
            raise ValueError("table entry is missing a field")
        if type(entry) is not Entry or type(entry.marker) is not int \
                or not (entry.claim is entry or entry.claim is None):
            raise ValueError("table entries must be exact Entry objects")
    return table


# ---------------------------------------------------------------------------
# Claim (0x61c1e10) and the per-thread seed (0x61c4080).
# ---------------------------------------------------------------------------

class SeedState:
    """Per-thread LCG seed cell; None means "not yet seeded". """

    def __init__(self, seed=None):
        self.seed = None if seed is None else _dword(seed)

    def advance(self):
        """Advance once by *0x41a7 mod 0x7fffffff and store it back."""
        state = object.__getattribute__(self, "__dict__")
        if type(state) is not dict or not any(
                type(key) is str and key == "seed" for key in state):
            raise ValueError("seed state is missing field 'seed'")
        self.seed = mersenne_step(self.seed)
        return self.seed


def pick_index(cpu, seed_state, shift):
    """Shard index: CPUID value masked, or the advanced seed masked."""
    # Shift is the dword at T+0x8; the cpu result is a signed
    # 32-bit value (-1 selects the seed fallback).
    mask = (1 << (_dword(shift) & 31)) - 1
    cpu = _s32(cpu)
    if cpu >= 0:
        return cpu & mask
    # The seed cell is read only on this fallback path; there it
    # must be the exact SeedState, not a duck-typed advance().
    if type(seed_state) is not SeedState:
        raise ValueError("seed_state must be an exact SeedState")
    return seed_state.advance() & mask


def claim(table, cpu, seed_state, create):
    """0x61c1e10 GetCachedZSTDUncompressData.

    `create` is the DCtx factory (0x628c0b0). Returns (obj, index):
    the shared slot object with its index, or a fresh private object
    with index -1 when the slot was already claimed. The out pair
    starts as (None, -1), exactly as the binary initialises it.
    """
    _validate_table(table)
    out_obj, out_index = None, -1
    index = pick_index(cpu, seed_state, table.shift)
    entry = table.entries[index]
    if entry.claim is entry:
        # lock cmpxchg(entry+0x10, expect=entry, new=0) succeeded.
        # 0x61c1e69..0x61c1e70: mov 0x0(%rbp),%rax; test %rax,%rax; je 0x61c1e90
        if _is_null_pointer(entry.obj) and not callable(create):
            raise ValueError("create must be callable")
        entry.claim = None
        if _is_null_pointer(entry.obj):
            entry.obj = create()
            entry.marker = MARKER_OWNED
        out_obj, out_index = entry.obj, index
    else:
        # Contended: the slot is already claimed. A fresh private
        # DCtx goes to the caller, never into the slot.
        if out_obj is None:
            if not callable(create):
                raise ValueError("create must be callable")
            out_obj, out_index = create(), -1
    return out_obj, out_index


# ---------------------------------------------------------------------------
# DCtx create (0x628c0b0, ZSTD_createDCtx).
# ---------------------------------------------------------------------------

def cpu_feature_flag(max_leaf, leaf7_ebx):
    """+0x75e4: 0 when max leaf <= 6; else 1 iff leaf-7 EBX has both
    bits 3 and 8 set (BMI1 + BMI2), else 0."""
    # 0x628c171 uses ja after comparing eax with six.
    if _dword(max_leaf) <= 6:
        return 0
    return 1 if (_dword(leaf7_ebx) & 0x108) == 0x108 else 0


def create_dctx(max_leaf, leaf7_ebx):
    """0x628c0b0: malloc(0x176f8) plus the pinned field initialisation.

    Returns the field map (offset -> value) of the fresh context;
    every other byte is untouched malloc memory, as in the binary.
    """
    fields = {
        0x75C0: 0, 0x75D8: 0, 0x74D8: 0, 0x75FC: 0,
        0x7620: 0, 0x7628: 0, 0x7648: 0, 0x761C: 0,
        0x7668: 0, 0x7670: 0, 0x767C: 0, 0x176E8: 0,
        0x75E0: 1, 0x75B0: 0, 0x75B8: 0, 0x75E8: 0, 0x75F0: 0, 0x7608: 0,
        0x7638: 0x8000001, 0x7680: 0, 0x7598: 0,
        0x7610: 0, 0x7614: 0,
        0x75E4: cpu_feature_flag(max_leaf, leaf7_ebx),
    }
    return {"size": DCTX_SIZE, "fields": fields}


# ---------------------------------------------------------------------------
# Teardown (0x61c1d60) and the kind-7 holder factory (0x61c1ce0).
# ---------------------------------------------------------------------------

def teardown(table, free):
    """0x61c1d60: free each owned slot object (marker == -1), then
    delete[] the array and delete the 16-byte table. Returns the
    list of freed objects, in the binary's last-to-first order."""
    freed = []
    if table is None:
        return freed
    _validate_table(table, allow_dead=True)
    if not table.alive:
        return freed
    # teardown-61c1d60.objdump.txt 0x61c1d9d (test %rdi,%rdi) skips null
    # pointer qwords (None, 0, 2**64); 0x61c1da2 (cmpq $0xffffffffffffffff,
    # 0x8(%rbx)) tests the full 64-bit qword marker rather than Python signed
    # equality to -1.
    if any(not _is_null_pointer(entry.obj)
           and _qword(entry.marker, "entry marker") == MARKER_OWNED_QWORD
           for entry in table.entries) and not callable(free):
        raise ValueError("free must be callable")
    for entry in reversed(table.entries):
        if (not _is_null_pointer(entry.obj)
                and _qword(entry.marker, "entry marker") == MARKER_OWNED_QWORD):
            free(entry.obj)
            freed.append(entry.obj)
    table.entries = []
    table.alive = False
    return freed


def make_holder(kind, arg_a, arg_b, create):
    """0x61c1ce0: the kind-7 holder factory. Any kind other than 7
    returns None; kind 7 builds the 0x38-byte object with a fresh
    DCtx at +0x18."""
    # Kind is one byte; field_c is the dword at +0xc and
    # field_10 the qword at +0x10. A non-7 kind byte returns
    # None with arg_a/arg_b unread; malformed spellings refuse.
    if type(kind) is not int:
        raise ValueError("kind must be an exact integer")
    if kind & 0xFF != KIND_ZSTD:
        return None
    if not callable(create):
        raise ValueError("create must be callable")
    return {
        "size": 0x38,
        "vtable": FACTORY_VTABLE,
        "kind_byte": KIND_ZSTD,
        "field_c": _dword(arg_a),
        "field_10": _qword(arg_b, "field +0x10"),
        "dctx": create(),
        "field_20": 0,
        "field_28": 0,
        "field_30": 0,
    }


# ---------------------------------------------------------------------------
# Static getter (0x61c2120 + 0x61c20d0): build once, return the table.
# ---------------------------------------------------------------------------

class Cache:
    """The function-local static: built once, torn down at exit."""

    def __init__(self):
        self.table = None
        self.built = False

    def get(self, ncpu):
        state = object.__getattribute__(self, "__dict__")
        for name in ("table", "built"):
            if type(state) is not dict or not any(
                    type(key) is str and key == name for key in state):
                raise ValueError("cache is missing field %r" % name)
        if type(self.built) is not bool:
            raise ValueError("cache built flag must be an exact bool")
        if not self.built:
            if self.table is not None:
                raise ValueError("unbuilt cache must hold no table")
            self.table = build_table(ncpu)
            self.built = True
        else:
            _validate_table(self.table, allow_dead=True)
        return self.table
