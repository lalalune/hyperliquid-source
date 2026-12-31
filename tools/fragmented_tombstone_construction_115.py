

def _exact_dict(*args, **kwargs):
    # dict(pairs) silently keeps the last value for a
    # duplicated key, so a record spelling a key twice reads
    # as a record it is not. Evidence records spell each key
    # once; a duplicate refuses.
    if kwargs or not args:
        return dict(*args, **kwargs)
    value = args[0]
    if type(value) is dict:
        return dict(value)
    items = list(value)
    seen = []
    for key, _val in items:
        if any(key == old and type(key) is type(old) for old in seen):
            raise ValueError('duplicate key in record pairs')
        seen.append(key)
    return dict(items)

"""Model of node #115 FragmentedRangeTombstoneIterator construction paths.

Pinned from the node #115 binary (SHA-256 a6e2897c...; see
research/work-items/RE-001-fragmented-tombstone-construction-115/):
the three constructors of the 0xc8-byte iterator, the per-caller
arg6, SplitBySnapshot with its list probe and once-initializer, and
the TruncatedRangeDelIterator consumer that re-wraps the split map.

Constructors (vendor symbols in research/catalogue/byte-coverage.json):
- ctor A 0x5f31380: C1(FragmentedRangeTombstoneList*, icmp, seq, slice, arg6)
- ctor List 0x5f31470: C1(shared_ptr<FragmentedRangeTombstoneList>, ...)
- ctor Cache 0x5f315a0: C1(shared_ptr<FragmentedRangeTombstoneListCache>, ...)
All take (this, list-or-shared_ptr, icmp, seq, upper_bound slice, arg6)
in (rdi, rsi, rdx, rcx, r8, r9). The List struct is 0xe8 bytes (built
by 0x5f37410); the Cache struct carries its embedded List* at +0x28.

Field map of the 0xc8 iterator (from #3674/#3900, corrected here):
+0x00 vtable 0x64ccae0+0x10; +0x08 Cleanable; +0x28/+0x30 icmp+0x8;
+0x38 icmp; +0x40 icmp+0x8; +0x48/+0x50 List holder (ctor List only);
+0x58/+0x60 Cache holder (ctor Cache only); +0x68 list/cache+0x28;
+0x70 read seq; +0x78 arg6; +0x80 upper_bound; +0x88/+0x98 frag ptr;
+0x90/+0xa0 seq ptr; +0xa8 cached-key string (inline buffer at +0xb8).
"""


def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

# --- layout constants -------------------------------------------------------
ITERATOR_SIZE = 0xC8
LIST_SIZE = 0xE8
TRUNCATED_SIZE = 0x48
VTABLE = 0x64CCAF0  # 0x64ccae0+0x10
VTABLE_START = 0x64CCAE0
GLOBAL_ATOMICITY_SELECTOR = 0x64ED290  # byte: 0 -> lock addl, else plain addl
PACKED_COUNTS = 0x100000001  # use_count 1 + weak_count 1 packed

# Offsets within the iterator.
OFF_VTABLE = 0x00
OFF_LIST_HOLDER_PTR = 0x48
OFF_LIST_HOLDER_CTRL = 0x50
OFF_CACHE_HOLDER_PTR = 0x58
OFF_CACHE_HOLDER_CTRL = 0x60
OFF_LIST_PTR = 0x68
OFF_READ_SEQ = 0x70
OFF_ARG6 = 0x78
OFF_UPPER_BOUND = 0x80
OFF_FRAG = 0x88
OFF_SEQ = 0x90

# Offsets within the List (0xe8) and Cache structs.
LIST_FRAG_END = 0x08    # iterator +0x88/+0x98 copy this
LIST_SEQ_BASE = 0x20    # iterator +0x90/+0xa0 copy list+0x20 (movdqu 0x18 + movlpd 0x8)
CACHE_SEQ_BASE = 0x20   # iterator +0x90/+0xa0 copy this (ctor Cache)
CACHE_LIST_PTR = 0x28   # iterator +0x68 copies this (ctor Cache)
LIST_ONCE_FLAG = 0x48  # pthread_once_t for the seqnum index
LIST_INDEX_HEADER = 0x58  # _Rb_tree header (sentinel); root at +0x60
LIST_INDEX_COUNT = 0x78

MAX_SEQNUM = 0xFFFFFFFFFFFFFFFF  # kMaxSequenceNumber: -1 as u64
SPLIT_MAX_SEQNUM = 0x00FFFFFFFFFFFFFF  # kMaxSequenceNumber in SplitBySnapshot (0x5f339e1)
MASK64 = (1 << 64) - 1


def _qword(value, label):
    _require_fields('MASK64')
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & MASK64


def _is_null_pointer(value):
    _require_fields('MASK64')
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _count(value, label):
    # The shared_ptr counts at ctrl+0x8/+0xc are 32-bit words: the
    # copy bump is an `addl` and the packed compare reads both
    # dwords, so bits above 32 never reach either. A bool/float/
    # int-subclass spelling is not a dword and must not alias one.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & 0xFFFFFFFF


class SharedPtr:
    """A std::shared_ptr {ptr, ctrl} with packed use/weak counts.

    The copy in the ctors bumps the use count at ctrl+0x8: `lock addl`
    when the global byte at 0x64ed290 is 0, else a plain `addl`
    (the _Sp_locker rule, same as #3674). Release (_M_release
    0x5d350c0) disposes when the packed counts are 0x100000001
    (use 1, weak 1); otherwise it decrements the use count and
    disposes via 0x5d35070 when it reaches 0.
    """

    def __init__(self, ptr, ctrl, use_count=1, weak_count=1):
        _require_fields('_count')
        self.ptr = ptr
        self.ctrl = ctrl
        self.use_count = _count(use_count, "use_count")
        self.weak_count = _count(weak_count, "weak_count")

    def packed(self):
        # Re-read both counts at dword width: a field mutated to a
        # wide/bool/float spelling after construction is read (or
        # refused) exactly as the native packed compare reads it.
        _require_fields('_count')
        return (_count(self.use_count, "use_count")
                | (_count(self.weak_count, "weak_count") << 32))

    def copy(self):
        """Copy-construct: bump the use count, return the new holder."""
        _require_fields('SharedPtr', '_count', '_is_null_pointer', 'MASK64')
        if _is_null_pointer(self.ctrl):
            # 0x5f314d7..0x5f314e7 / 0x5f31603..0x5f31618: store {ptr, ctrl}
            # before testing ctrl (`test %rax,%rax`); a null ctrl (None, 0,
            # 2**64) skips only the refcount bump.
            ctrl_val = None if self.ctrl is None else 0
            return SharedPtr(self.ptr, ctrl_val, 0, 0)
        # The bump is an `addl`: it wraps at 32 bits.
        return SharedPtr(self.ptr, self.ctrl,
                         (_count(self.use_count, "use_count") + 1)
                         & 0xFFFFFFFF,
                         _count(self.weak_count, "weak_count"))

    def release(self):
        """Mutate counts per _M_release (0x5d350c0) / last-use (0x5d35070)
        and return 'dispose' when this release destroys the object,
        else 'decrement' (or 'noop' for null ctrl)."""
        _require_fields('PACKED_COUNTS', '_count', '_is_null_pointer')
        if _is_null_pointer(self.ctrl):
            return "noop"
        if self.packed() == PACKED_COUNTS:
            self.use_count = 0
            self.weak_count = 0
            return "dispose"
        old_use = _count(self.use_count, "use_count")
        self.use_count = (old_use - 1) & 0xFFFFFFFF
        if old_use == 1:
            self.weak_count = (
                _count(self.weak_count, "weak_count") - 1) & 0xFFFFFFFF
            return "dispose"
        return "decrement"


class FragmentList:
    """The 0xe8 FragmentedRangeTombstoneList as the ctors see it.

    frag_end: the value at list+0x08 (iterator frag pointer source).
    seq_base: the value at list+0x20 (iterator +0x90/+0xa0 seq end source,
    loaded as the high qword of movdqu 0x18(%rax),%xmm0 + movlpd 0x8(%rax),%xmm0).
    seqs: the u64 seqnum array at list+0x18..+0x20 (the per-fragment
    seqnums the once-initializer indexes). index: the lazily built
    sorted deduped set of seqs, or None before the first probe.
    """

    def __init__(self, frag_end, seq_base, seqs):
        self.frag_end = frag_end
        self.seq_base = seq_base
        self.seqs = list(seqs)
        self.index = None
        self.index_count = 0

    def ensure_index(self):
        """Once-initializer 0x5f2eb90: build the deduped sorted seqnum
        set (an _Rb_tree keyed by seqnum, nodes 0x28 bytes, key +0x20)
        from the seq array. Idempotent: pthread_once guards it."""
        _require_fields('_qword')
        if self.index is None:
            if type(self.seqs) is not list:
                raise ValueError("seqs must be an exact list")
            self.index = sorted(set(_qword(seq, "seqnum")
                                    for seq in self.seqs))
            self.index_count = len(self.index)
        return self.index


class FragmentCache:
    """The FragmentedRangeTombstoneListCache as ctor Cache sees it.

    frag_end: the value at cache+0x08 (iterator frag pointer source).
    seq_base: the value at cache+0x20 (iterator seq pointer source).
    list_ptr: the value at cache+0x28 (iterator +0x68 source).
    """

    def __init__(self, frag_end, seq_base, list_ptr):
        self.frag_end = frag_end
        self.seq_base = seq_base
        self.list_ptr = list_ptr


class Iterator:
    """The 0xc8 FragmentedRangeTombstoneIterator field state."""

    def __init__(self, fields):
        self.fields = fields

    def __getitem__(self, off):
        return self.fields[off]

    @property
    def list_holder(self):
        _require_fields('OFF_LIST_HOLDER_PTR')
        return self.fields[OFF_LIST_HOLDER_PTR]

    @property
    def cache_holder(self):
        _require_fields('OFF_CACHE_HOLDER_PTR')
        return self.fields[OFF_CACHE_HOLDER_PTR]

    @property
    def arg6(self):
        _require_fields('OFF_ARG6')
        return self.fields[OFF_ARG6]

    @property
    def read_seq(self):
        _require_fields('OFF_READ_SEQ')
        return self.fields[OFF_READ_SEQ]


def _base_fields(icmp, seq, upper_bound, arg6, frag_end, seq_base):
    """Fields shared by all three ctors: vtable, comparator quad,
    read seq, arg6, upper bound, frag/seq pointers and their shadows,
    and the empty inline cached-key string."""
    _require_fields('MASK64', 'OFF_ARG6', 'OFF_FRAG', 'OFF_READ_SEQ', 'OFF_SEQ', 'OFF_UPPER_BOUND', 'OFF_VTABLE', 'VTABLE', '_qword')
    icmp = _qword(icmp, "icmp")
    icmp_plus = (icmp + 0x8) & MASK64
    seq = _qword(seq, "seq")
    arg6 = _qword(arg6, "arg6")
    frag_end = _qword(frag_end, "frag_end")
    seq_base = _qword(seq_base, "seq_base")
    return {
        OFF_VTABLE: VTABLE,
        0x28: icmp_plus,
        0x30: icmp_plus,
        0x38: icmp,
        0x40: icmp_plus,
        OFF_READ_SEQ: seq,
        OFF_ARG6: arg6,
        OFF_UPPER_BOUND: upper_bound,
        OFF_FRAG: frag_end,
        0x98: frag_end,
        OFF_SEQ: seq_base,
        0xA0: seq_base,
        0xA8: "inline",
        0xB0: 0,
        0xB8: 0,
    }


def _exact_shared(shared, ptr_type, label):
    # The ctors take one exact holder spelling: a SharedPtr
    # subclass/duck can lie through ptr/copy about which object
    # (and use count) is copied, and a Cache ptr in the List
    # ctor (or a List ptr in the Cache ctor, which crashed raw
    # on list_ptr) is not the shared_ptr<T> the ctor copies.
    _require_fields('SharedPtr')
    if type(shared) is not SharedPtr or type(shared.ptr) is not ptr_type:
        raise ValueError("%s must be an exact SharedPtr" % label)
    return shared


def ctor_a(frag_list, icmp, seq, upper_bound, arg6):
    """Ctor A 0x5f31380 (raw list): both holders null, +0x68 = list,
    frag/seq pointers from list+0x08/+0x18."""
    # Exact List only, as in probe: a subclass/duck (or a Cache,
    # which shares the frag_end/seq_base spellings) is not the
    # 0xe8 list whose +0x08/+0x18 fields ctor A copies.
    _require_fields('FragmentList', 'Iterator', 'OFF_CACHE_HOLDER_CTRL', 'OFF_CACHE_HOLDER_PTR', 'OFF_LIST_HOLDER_CTRL', 'OFF_LIST_HOLDER_PTR', 'OFF_LIST_PTR', '_base_fields')
    if type(frag_list) is not FragmentList:
        raise ValueError("frag_list must be an exact FragmentList")
    fields = _base_fields(icmp, seq, upper_bound, arg6,
                          frag_list.frag_end, frag_list.seq_base)
    fields[OFF_LIST_HOLDER_PTR] = None
    fields[OFF_LIST_HOLDER_CTRL] = None
    fields[OFF_CACHE_HOLDER_PTR] = None
    fields[OFF_CACHE_HOLDER_CTRL] = None
    fields[OFF_LIST_PTR] = frag_list
    return Iterator(fields)


def ctor_list(shared_list, icmp, seq, upper_bound, arg6):
    """Ctor List 0x5f31470 (shared_ptr<List>): the shared_ptr is copied
    into +0x48/+0x50 with the use-count bump; +0x68 = the list pointer;
    the Cache holder stays null; bounds from list+0x08/+0x18."""
    _require_fields('FragmentList', 'Iterator', 'OFF_CACHE_HOLDER_CTRL', 'OFF_CACHE_HOLDER_PTR', 'OFF_LIST_HOLDER_CTRL', 'OFF_LIST_HOLDER_PTR', 'OFF_LIST_PTR', '_base_fields', '_exact_shared')
    _exact_shared(shared_list, FragmentList, "shared_list")
    fields = _base_fields(icmp, seq, upper_bound, arg6,
                          shared_list.ptr.frag_end, shared_list.ptr.seq_base)
    holder = shared_list.copy()
    fields[OFF_LIST_HOLDER_PTR] = holder.ptr
    fields[OFF_LIST_HOLDER_CTRL] = holder.ctrl
    fields[OFF_CACHE_HOLDER_PTR] = None
    fields[OFF_CACHE_HOLDER_CTRL] = None
    fields[OFF_LIST_PTR] = shared_list.ptr
    it = Iterator(fields)
    it.holder_use_count = holder.use_count
    return it


def ctor_cache(shared_cache, icmp, seq, upper_bound, arg6):
    """Ctor Cache 0x5f315a0 (shared_ptr<Cache>): the shared_ptr is copied
    into +0x58/+0x60 with the use-count bump; +0x68 = cache+0x28; the
    List holder stays null; bounds from cache+0x08/+0x20."""
    _require_fields('FragmentCache', 'Iterator', 'OFF_CACHE_HOLDER_CTRL', 'OFF_CACHE_HOLDER_PTR', 'OFF_LIST_HOLDER_CTRL', 'OFF_LIST_HOLDER_PTR', 'OFF_LIST_PTR', '_base_fields', '_exact_shared')
    _exact_shared(shared_cache, FragmentCache, "shared_cache")
    fields = _base_fields(icmp, seq, upper_bound, arg6,
                          shared_cache.ptr.frag_end, shared_cache.ptr.seq_base)
    holder = shared_cache.copy()
    fields[OFF_LIST_HOLDER_PTR] = None
    fields[OFF_LIST_HOLDER_CTRL] = None
    fields[OFF_CACHE_HOLDER_PTR] = holder.ptr
    fields[OFF_CACHE_HOLDER_CTRL] = holder.ctrl
    fields[OFF_LIST_PTR] = shared_cache.ptr.list_ptr
    it = Iterator(fields)
    it.holder_use_count = holder.use_count
    return it


def probe(frag_list, lower, snapshot):
    """List probe 0x5f31250(list, lower, snapshot): pthread_once over
    list+0x48 builds the index, then lower_bound(lower) over the
    sorted seqnum set; returns True iff a key exists and it is <=
    snapshot (`cmp 0x20(%rsi), %r12; setae %al`), i.e. iff an indexed
    seqnum lies in [lower, snapshot]."""
    # Validate the bounds before the once-initializer runs: a
    # malformed lower/snapshot used to build (and cache) the
    # seqnum index first and only then refuse, so a refused
    # probe still performed the pthread_once side effect.
    _require_fields('FragmentList', '_qword')
    lower = _qword(lower, "lower")
    snapshot = _qword(snapshot, "snapshot")
    if type(frag_list) is not FragmentList:
        raise ValueError("frag_list must be an exact FragmentList")
    index = frag_list.ensure_index()
    lo = None
    for key in index:
        if key >= lower:
            lo = key
            break
    if lo is None:
        return False
    return lo <= snapshot


def split_by_snapshot(frag_list, icmp, snapshots, upper_bound):
    """SplitBySnapshot 0x5f33950: iterates snapshots ascending plus a
    final trailing stripe with snapshot = 0x00ffffffffffffff
    (`movabs $0xffffffffffffff, %rbx` at 0x5f339e1), with lower
    starting at 0 and advancing to (prev + 1) & MASK64. For each
    stripe, probe(list, lower, snapshot); when True, build an iterator
    via ctor A with (list, icmp, seq = snapshot, slice = upper_bound,
    arg6 = lower) and emplace it into the snapshot -> iterator map
    (first wins: a duplicate snapshot key keeps the first iterator and
    the new one is destroyed via D1). Returns the map."""
    # Validate the whole snapshot list (and icmp) before the
    # first probe: a malformed later snapshot used to surface
    # only after the index was built and earlier iterators
    # constructed, and a str/dict snapshots value iterated its
    # characters/keys as snapshot spellings.
    _require_fields('MASK64', 'SPLIT_MAX_SEQNUM', '_qword', 'ctor_a', 'probe')
    if type(snapshots) not in (list, tuple):
        raise ValueError("snapshots must be an exact list/tuple")
    _qword(icmp, "icmp")
    snapshots = [_qword(raw, "snapshot") for raw in snapshots]
    result = {}
    lower = 0
    for idx in range(len(snapshots) + 1):
        snapshot = snapshots[idx] if idx < len(snapshots) else SPLIT_MAX_SEQNUM
        if probe(frag_list, lower, snapshot):
            if snapshot not in result:
                result[snapshot] = ctor_a(
                    frag_list, icmp, snapshot, upper_bound, lower)
        lower = (snapshot + 1) & MASK64
    return result


def truncated_split_by_snapshot(inner_map, truncated_fields):
    """TruncatedRangeDelIterator::SplitBySnapshot 0x5f269e0: for each
    (snapshot, iterator) in the inner map ascending, wrap the iterator
    in a fresh 0x48-byte TruncatedRangeDelIterator (ctor 0x5f25960,
    by contract) and insert it into the outer snapshot -> truncated
    map. This model records the wrapping and the key order, not the
    wrapper ctor's internals."""
    result = {}
    for snapshot in sorted(inner_map):
        result[snapshot] = {
            "wrapped_iterator": inner_map[snapshot],
            "outer_fields": _exact_dict(truncated_fields),
        }
    return result


def block_table_new_iterator(shared_list, icmp, snapshot, upper_bound):
    """BlockBasedTable::NewRangeTombstoneIterator 0x60fcee0: null list
    -> null; else ctor List with seq = snapshot (or 0x00ffffffffffffff
    kMaxSequenceNumber via 0x60fcefe movabs when the ReadOptions snapshot
    is absent), slice = ReadOptions+0x58, arg6 = 0."""
    _require_fields('SPLIT_MAX_SEQNUM', 'SharedPtr', '_is_null_pointer', 'ctor_list')
    if shared_list is None:
        return None
    # A duck with ptr None is not the null shared_ptr<List>:
    # only the exact holder's null arm returns null unread.
    if type(shared_list) is not SharedPtr:
        raise ValueError("shared_list must be an exact SharedPtr")
    # 0x60fcef2..0x60fcefc: mov 0x208(%rax),%rbx; test %rbx,%rbx; je 0x60fcf50.
    if _is_null_pointer(shared_list.ptr):
        return None
    # 0x60fcefe: movabs $0xffffffffffffff,%r13 when snapshot is null.
    seq = SPLIT_MAX_SEQNUM if snapshot is None else snapshot
    return ctor_list(shared_list, icmp, seq, upper_bound, 0)


def compaction_new_iterator(frag_list, icmp):
    """CompactionRangeDelAggregator::NewIterator 0x5f29140: build a
    make_shared<FragmentedRangeTombstoneList> via the List ctor
    0x5f37410 from a TruncatedRangeDelMergingIter source (by contract),
    then ctor List with seq = 0x00ffffffffffffff (0x5f293a3 movabs),
    slice = null, arg6 = 0."""
    _require_fields('SPLIT_MAX_SEQNUM', 'SharedPtr', 'ctor_list')
    shared = SharedPtr(frag_list, ctrl=id(frag_list), use_count=1)
    return ctor_list(shared, icmp, SPLIT_MAX_SEQNUM, None, 0)
