"""Python model of node #115's FragmentedRangeTombstoneIterator (RE-001).

Faithful model of the 33 windows in
research/work-items/RE-001-fragmented-tombstone-iterator-115/:
the whole iterator method family (seek/scan/top/max-seqnum/valid/
next/prev/key/value/status/destructors) over a fragment list, with
the comparator dispatch (slot 0xc8 CompareTimestamp, slot 0xd0
CompareWithoutTimestamp), the descending-seqnum search, the
upper-bound clamp, the two end-position variants and the key() cache
invalidation via the +0x98/+0xa0 shadow. Positions are (frag_index,
seq_index); frag_index None means the fragment pointer is the list
end. The seq index distinguishes the two end variants: seq_end
(len(seqnums)) vs seq_base (0).

Bound to node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
"""

MASK64 = (1 << 64) - 1


def _qword(value, label):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & MASK64


def _count(value, label):
    if type(value) is not int or value < 0:
        raise ValueError("%s must be an exact count" % label)
    return value


def _bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


# --- comparators -------------------------------------------------------

def memcmp(a, b):
    """Unsigned lexicographic byte compare, like C memcmp."""
    _bytes(a, "a")
    _bytes(b, "b")
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return -1 if a[i] < b[i] else 1
    if len(a) == len(b):
        return 0
    return -1 if len(a) < len(b) else 1


def reverse_memcmp(a, b):
    """Negated memcmp with a reversed length tiebreak (the Reverse
    Bytewise comparator: the longer of two prefix-related keys is the
    smaller one)."""
    _bytes(a, "a")
    _bytes(b, "b")
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return 1 if a[i] < b[i] else -1
    if len(a) == len(b):
        return 0
    return -1 if len(a) > len(b) else 1


class BytewiseComparator:
    """The builtin bytewise comparator: slot 0xd0 is plain memcmp,
    slot 0xc8 (CompareTimestamp) always returns 0. The binary
    short-circuits the upper-bound clamp when the slot-0xc8 function
    pointer is this builtin (consumed = 0, no clamp)."""

    timestamp_is_builtin = True

    def compare_without_timestamp(self, a, b):
        return memcmp(a, b)

    def compare_timestamp(self, a, b):
        _bytes(a, "a")
        _bytes(b, "b")
        return 0


class ReverseBytewiseComparator:
    """The builtin reverse-bytewise comparator: slot 0xd0 is the
    negated memcmp, slot 0xc8 always returns 0."""

    timestamp_is_builtin = True

    def compare_without_timestamp(self, a, b):
        return reverse_memcmp(a, b)

    def compare_timestamp(self, a, b):
        _bytes(a, "a")
        _bytes(b, "b")
        return 0


class TimestampedComparator:
    """A comparator with a real slot-0xc8 ordering (used by the tests
    to make the upper-bound clamp fire; the builtin comparators make
    it a no-op)."""

    timestamp_is_builtin = False

    def compare_without_timestamp(self, a, b):
        return memcmp(a, b)

    def compare_timestamp(self, a, b):
        return memcmp(a, b)


# --- structures --------------------------------------------------------

class Fragment:
    """One 0x30-byte fragment: start/end keys and the seqnum range."""

    def __init__(self, start, end, seq_begin, seq_end):
        self.start = _bytes(start, "start")
        self.end = _bytes(end, "end")
        self.seq_begin = _count(seq_begin, "seq_begin")
        self.seq_end = _count(seq_end, "seq_end")
        if self.seq_begin > self.seq_end:
            raise ValueError("seq range must not be inverted")

    def __repr__(self):
        return "Fragment(%r, %r, %d, %d)" % (
            self.start, self.end, self.seq_begin, self.seq_end)


class FragmentList:
    """The list at this+0x68: fragments, the seq array (descending
    within each fragment's range) and the parallel key array (16-byte
    Slice entries, one per seqnum index)."""

    def __init__(self, fragments, seqnums, keys):
        for label, value in (("fragments", fragments),
                             ("seqnums", seqnums), ("keys", keys)):
            if type(value) is not list:
                raise ValueError("%s must be an exact list" % label)
        self.fragments = list(fragments)
        self.seqnums = [_qword(seq, "seqnum") for seq in seqnums]
        self.keys = [_bytes(key, "key") for key in keys]
        if len(self.keys) != len(self.seqnums):
            raise ValueError("keys and seqnums must align")
        for f in self.fragments:
            if type(f) is not Fragment:
                raise ValueError("fragments must hold exact Fragments")
            _bytes(f.start, "start")
            _bytes(f.end, "end")
            _count(f.seq_begin, "seq_begin")
            _count(f.seq_end, "seq_end")
            if not 0 <= f.seq_begin <= f.seq_end <= len(self.seqnums):
                raise ValueError("fragment seq range out of bounds")
            for i in range(f.seq_begin, f.seq_end - 1):
                if self.seqnums[i] < self.seqnums[i + 1]:
                    raise AssertionError(
                        "seqnums must descend within a fragment range")

    def __len__(self):
        return len(self.fragments)


class SharedPtr:
    """A minimal shared_ptr (ptr + control block with a use count)
    for the destructor model."""

    def __init__(self, obj):
        self.obj = obj
        self.use = 1
        self.disposed = False

    def release(self, trace):
        if type(trace) is not list:
            raise ValueError("trace must be an exact list")
        _count(self.use, "use count")
        _bool(self.disposed, "disposed")
        """_M_release: the packed (use=1, weak=1) fast path disposes
        at once; otherwise the count decrements and dispose runs when
        it reaches 0."""
        if self.use == 1:
            self.use = 0
            self.disposed = True
            trace.append("dispose(%r)" % (self.obj,))
            return True
        self.use -= 1
        if self.use == 0:
            self.disposed = True
            trace.append("dispose(%r)" % (self.obj,))
            return True
        trace.append("decrement(%r -> %d)" % (self.obj, self.use))
        return False


# --- the iterator ------------------------------------------------------

TYPE_RANGE_DELETION = 0x0F


def pack_sequence_and_type(seq, typ):
    """PackSequenceAndType: (seq << 8) | type, little-endian u64."""
    seq = _qword(seq, "seq")
    if type(typ) is not int:
        raise ValueError("type must be an exact integer")
    return (((seq << 8) | (typ & 0xFF)) & MASK64).to_bytes(8, "little")


class FragmentedRangeTombstoneIterator:
    """The 0xc8-byte iterator. `frag` is a fragment index or None
    (the fragment pointer is the list end); `seq_idx` is an index
    into the seq array. The shadow (+0x98/+0xa0) records the position
    at which key() was last built."""

    def __init__(self, frag_list, comparator, read_seq, upper_bound=None,
                 arg6=0, from_cache=False, cache_ptr=None, second_ptr=None):
        if type(frag_list) is not FragmentList:
            raise ValueError("frag_list must be an exact FragmentList")
        if type(comparator) not in (BytewiseComparator,
                                    ReverseBytewiseComparator,
                                    TimestampedComparator):
            raise ValueError("comparator must be an exact comparator")
        if upper_bound is not None:
            _bytes(upper_bound, "upper_bound")
        _bool(from_cache, "from_cache")
        for label, ptr in (("cache_ptr", cache_ptr),
                           ("second_ptr", second_ptr)):
            if ptr is not None and type(ptr) is not SharedPtr:
                raise ValueError("%s must be an exact SharedPtr" % label)
        self.frag_list = frag_list
        self.comparator = comparator
        self.read_seq = _qword(read_seq, "read_seq")
        self.upper_bound = upper_bound
        self.arg6 = _qword(arg6, "arg6")
        self.cache_ptr = cache_ptr
        self.second_ptr = second_ptr
        # Ctor A (raw list): frag = frag end, seq = seq base.
        # Ctor B (cache): frag = frag end, seq = seq end.
        self.frag = None
        self.seq_idx = len(frag_list.seqnums) if from_cache else 0
        self.shadow_frag = self.frag
        self.shadow_seq_idx = self.seq_idx
        self.cached_key = b""
        self.destroyed = False

    # -- position helpers ------------------------------------------------

    def _validate(self):
        if type(self.frag_list) is not FragmentList:
            raise ValueError("frag_list must be an exact FragmentList")
        for label, value in (("fragments", self.frag_list.fragments),
                             ("seqnums", self.frag_list.seqnums),
                             ("keys", self.frag_list.keys)):
            if type(value) is not list:
                raise ValueError("%s must be an exact list" % label)
        for frag in self.frag_list.fragments:
            if type(frag) is not Fragment:
                raise ValueError("fragments must hold exact Fragments")
            _bytes(frag.start, "start")
            _bytes(frag.end, "end")
            _count(frag.seq_begin, "seq_begin")
            _count(frag.seq_end, "seq_end")
            if frag.seq_end > len(self.frag_list.seqnums):
                raise ValueError("fragment seq range out of bounds")
        for seq in self.frag_list.seqnums:
            if type(seq) is not int or seq < 0 or seq > MASK64:
                raise ValueError("seqnums must be exact qwords")
        for key in self.frag_list.keys:
            _bytes(key, "key")
        if type(self.comparator) not in (BytewiseComparator,
                                         ReverseBytewiseComparator,
                                         TimestampedComparator):
            raise ValueError("comparator must be an exact comparator")
        if self.comparator.timestamp_is_builtin is not \
                type(self.comparator).timestamp_is_builtin:
            raise ValueError("comparator flag must be exact")
        self.read_seq = _qword(self.read_seq, "read_seq")
        self.arg6 = _qword(self.arg6, "arg6")
        if self.upper_bound is not None:
            _bytes(self.upper_bound, "upper_bound")
        _bytes(self.cached_key, "cached_key")
        _bool(self.destroyed, "destroyed")
        for label, pos in (("frag", self.frag),
                           ("shadow_frag", self.shadow_frag)):
            if pos is not None:
                _count(pos, label)
                if pos >= len(self.frag_list.fragments):
                    raise ValueError("%s out of bounds" % label)
        for label, pos in (("seq_idx", self.seq_idx),
                           ("shadow_seq_idx", self.shadow_seq_idx)):
            _count(pos, label)
            if pos > len(self.frag_list.seqnums):
                raise ValueError("%s out of bounds" % label)

    def _set_end(self, seq_idx, update_shadow=False):
        self.frag = None
        self.seq_idx = seq_idx
        if update_shadow:
            self.shadow_frag = None
            self.shadow_seq_idx = seq_idx

    def _first_seq_le(self, begin, end):
        """The descending-seqnum binary search: the first index in
        [begin, end) with seqnums[i] <= read_seq, or end. Mirrors the
        binary's loop (go left when read_seq >= *mid, else right)."""
        seqs = self.frag_list.seqnums
        lo = begin
        n = end - begin
        while n > 0:
            half = n // 2
            mid = lo + half
            if self.read_seq >= seqs[mid]:
                n = half
            else:
                lo = mid + 1
                n = n - half - 1
        return lo

    def _first_frag_end_gt(self, key):
        """The first fragment with end_key > key (binary search via
        slot 0xd0), or len(fragments)."""
        frags = self.frag_list.fragments
        lo = 0
        n = len(frags)
        cmp = self.comparator.compare_without_timestamp
        while n > 0:
            half = n // 2
            mid = lo + half
            if cmp(key, frags[mid].end) < 0:
                n = half
            else:
                lo = mid + 1
                n = n - half - 1
        return lo

    def _first_frag_start_gt(self, key):
        """The first fragment with start_key > key (binary search via
        slot 0xd0), or len(fragments)."""
        frags = self.frag_list.fragments
        lo = 0
        n = len(frags)
        cmp = self.comparator.compare_without_timestamp
        while n > 0:
            half = n // 2
            mid = lo + half
            if cmp(key, frags[mid].start) < 0:
                n = half
            else:
                lo = mid + 1
                n = n - half - 1
        return lo

    def _clamp(self, frag_idx):
        """The upper-bound clamp: binary-search the key array over
        the fragment's range for the first entry with
        CompareTimestamp(entry, upper_bound) <= 0, and cut the seq
        window at that index when the current offset is below it.
        The loop mirrors the binary exactly: mid = base + (n/2);
        when the comparison is <= 0 the left half is kept (n = half),
        when it is > 0 the base advances past mid (lo = mid + 1) —
        so the search assumes the key array is sorted with the
        comparison decreasing in the entry index. No-op when there
        is no upper bound (null or empty slice), and no-op when the
        slot-0xc8 implementation is the builtin ret-0 function: the
        binary short-circuits the search in that case (consumed = 0),
        so the clamp never fires."""
        if self.upper_bound is None or len(self.upper_bound) == 0:
            return
        if getattr(self.comparator, "timestamp_is_builtin", False):
            return
        frag = self.frag_list.fragments[frag_idx]
        begin, end = frag.seq_begin, frag.seq_end
        keys = self.frag_list.keys
        cmp = self.comparator.compare_timestamp
        lo = begin
        n = end - begin
        while n > 0:
            half = n // 2
            mid = lo + half
            if cmp(keys[mid], self.upper_bound) <= 0:
                n = half
            else:
                lo = mid + 1
                n = n - half - 1
        consumed = lo - begin
        seq_offset = self.seq_idx - begin
        if seq_offset < consumed:
            self.seq_idx = begin + consumed

    def _search_and_clamp(self, frag_idx):
        frag = self.frag_list.fragments[frag_idx]
        self.seq_idx = self._first_seq_le(frag.seq_begin, frag.seq_end)
        self._clamp(frag_idx)

    def _advance_forward(self):
        """Step to the next fragment, re-searching its seqnums and
        clamping. Returns False when the end position is reached."""
        self.frag += 1
        if self.frag >= len(self.frag_list.fragments):
            self._set_end(len(self.frag_list.seqnums))
            return False
        self._search_and_clamp(self.frag)
        return True

    def _step_back(self):
        """Step to the previous fragment, re-searching its seqnums
        and clamping. Returns False when the end position is reached
        (at the first fragment)."""
        if self.frag == 0:
            self._set_end(len(self.frag_list.seqnums))
            return False
        self.frag -= 1
        self._search_and_clamp(self.frag)
        return True

    # -- the positioning methods -----------------------------------------

    def valid(self):
        self._validate()
        return (self.frag_list is not None
                and self.frag is not None)

    def seek_to_first(self):
        self._validate()
        if len(self.frag_list.fragments) == 0:
            self._set_end(0)
            return
        self.frag = 0
        self.seq_idx = 0

    def seek_to_last(self):
        self._validate()
        frags = self.frag_list.fragments
        if len(frags) == 0:
            self._set_end(len(self.frag_list.seqnums))
            return
        self.frag = len(frags) - 1
        self.seq_idx = frags[-1].seq_end - 1

    def seek_to_covering_tombstone(self, key):
        self._validate()
        frags = self.frag_list.fragments
        if len(frags) == 0:
            self._set_end(len(self.frag_list.seqnums))
            return
        _bytes(key, "key")
        j = self._first_frag_end_gt(key)
        if j >= len(frags):
            self._set_end(len(self.frag_list.seqnums))
            return
        self.frag = j
        self._search_and_clamp(j)

    def seek_for_prev_to_covering_tombstone(self, key):
        self._validate()
        frags = self.frag_list.fragments
        if len(frags) == 0:
            self._set_end(len(self.frag_list.seqnums))
            return
        _bytes(key, "key")
        j = self._first_frag_start_gt(key)
        if j == 0:
            # No fragment starts at or before the key: the end
            # position with the seq_base variant.
            self._set_end(0)
            return
        self.frag = j - 1
        self._search_and_clamp(j - 1)

    def scan_forward_to_visible_tombstone(self):
        self._validate()
        while True:
            if self.frag is None:
                return
            frag = self.frag_list.fragments[self.frag]
            if self.seq_idx == frag.seq_end:
                if not self._advance_forward():
                    return
                continue
            if self.frag_list.seqnums[self.seq_idx] >= self.arg6:
                return
            if not self._advance_forward():
                return

    def scan_backward_to_visible_tombstone(self):
        self._validate()
        while True:
            if self.frag is None:
                return
            frag = self.frag_list.fragments[self.frag]
            if self.seq_idx == frag.seq_end:
                if not self._step_back():
                    return
                continue
            if self.frag_list.seqnums[self.seq_idx] >= self.arg6:
                return
            if not self._step_back():
                return

    def seek_to_top_first(self):
        self._validate()
        if len(self.frag_list.fragments) == 0:
            self._set_end(len(self.frag_list.seqnums))
            return
        self.frag = 0
        self._search_and_clamp(0)
        self.scan_forward_to_visible_tombstone()

    def seek_to_top_last(self):
        self._validate()
        frags = self.frag_list.fragments
        if len(frags) == 0:
            self._set_end(len(self.frag_list.seqnums))
            return
        self.frag = len(frags) - 1
        self._search_and_clamp(len(frags) - 1)
        self.scan_backward_to_visible_tombstone()

    def seek(self, key):
        self._validate()
        if len(self.frag_list.fragments) == 0:
            self._set_end(len(self.frag_list.seqnums))
            return
        self.seek_to_covering_tombstone(key)
        self.scan_forward_to_visible_tombstone()

    def seek_for_prev(self, key):
        self._validate()
        if len(self.frag_list.fragments) == 0:
            self._set_end(len(self.frag_list.seqnums))
            return
        self.seek_for_prev_to_covering_tombstone(key)
        self.scan_backward_to_visible_tombstone()

    def top_next(self):
        self._validate()
        if self.frag is None:
            return
        self.frag += 1
        if self.frag >= len(self.frag_list.fragments):
            # The seq pointer is left as-is; Valid() is false.
            self.frag = None
            return
        self._search_and_clamp(self.frag)
        self.scan_forward_to_visible_tombstone()

    def top_prev(self):
        self._validate()
        if self.frag is None:
            return
        if self.frag == 0:
            # The end position with the seq_base variant (differs
            # from Prev's seq_end variant).
            self._set_end(0)
            return
        self.frag -= 1
        self._search_and_clamp(self.frag)
        self.scan_backward_to_visible_tombstone()

    def next(self):
        self._validate()
        if self.frag is None:
            return
        frag = self.frag_list.fragments[self.frag]
        self.seq_idx += 1
        if self.seq_idx == frag.seq_end:
            self.frag += 1
            if self.frag >= len(self.frag_list.fragments):
                self.frag = None

    def prev(self):
        self._validate()
        if self.seq_idx == 0:
            # The seq-array base: the end position (seq_end variant)
            # with the shadow updated too.
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return
        self.seq_idx -= 1
        if self.frag is None:
            self.frag = len(self.frag_list.fragments) - 1
        elif self.seq_idx == self.frag_list.fragments[self.frag].seq_begin - 1:
            self.frag -= 1

    # -- accessors --------------------------------------------------------

    def key(self):
        self._validate()
        if self.frag is None:
            return self.cached_key
        if self.seq_idx == len(self.frag_list.seqnums):
            return self.cached_key
        if (self.frag, self.seq_idx) == (self.shadow_frag, self.shadow_seq_idx):
            return self.cached_key
        frag = self.frag_list.fragments[self.frag]
        seq = self.frag_list.seqnums[self.seq_idx]
        self.cached_key = frag.start + pack_sequence_and_type(seq, TYPE_RANGE_DELETION)
        self.shadow_frag = self.frag
        self.shadow_seq_idx = self.seq_idx
        return self.cached_key

    def value(self):
        self._validate()
        if self.frag is None:
            return b""
        return self.frag_list.fragments[self.frag].end

    def slot11_user_key(self):
        self._validate()
        """The shared slot-11 accessor: key() minus the 8-byte
        internal-key trailer."""
        k = self.key()
        return k[:-8] if len(k) >= 8 else b""

    def status(self):
        self._validate()
        return "OK"

    def next_and_get_result(self):
        self._validate()
        """NextAndGetResult: Next, then Valid, then key() into the
        result (key Slice at +0x0/+0x8, a u16 0 at +0x10)."""
        self.next()
        valid = self.valid()
        result = {"key": None, "extra_u16": 0, "valid": valid}
        if valid:
            result["key"] = self.key()
        return result

    def max_covering_tombstone_seqnum(self, key):
        self._validate()
        self.seek_to_covering_tombstone(key)
        if not self.valid():
            return 0
        frag = self.frag_list.fragments[self.frag]
        if self.seq_idx == frag.seq_end:
            return 0
        if self.comparator.compare_without_timestamp(key, frag.start) < 0:
            return 0
        return self.frag_list.seqnums[self.seq_idx]

    # -- destructor ---------------------------------------------------------

    def key_cache_is_heap(self):
        self._validate()
        """The cached-key string is heap-allocated once it outgrows
        the 15-byte inline buffer (libstdc++ SSO)."""
        return len(self.cached_key) > 15

    def destroy(self, delete_self=False):
        self._validate()
        _bool(delete_self, "delete_self")
        """D1 (delete_self=False) / D0 (delete_self=True). Returns the
        operation trace."""
        trace = ["reset_vtable"]
        if self.key_cache_is_heap():
            trace.append("free_key_cache_heap")
        if self.cache_ptr is not None:
            self.cache_ptr.release(trace)
        if self.second_ptr is not None:
            self.second_ptr.release(trace)
        trace.append("reset_base_vtable")
        trace.append("cleanable_do_cleanup")
        if delete_self:
            trace.append("operator_delete_this_0xc8")
        self.destroyed = True
        return trace
