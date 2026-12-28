"""Python model of node #115's FragmentedRangeTombstoneIterator (RE-001).

Faithful model of the 33 windows in
research/work-items/RE-001-fragmented-tombstone-iterator-115/:
the whole iterator method family (seek/scan/top/max-seqnum/valid/
next/prev/key/value/status/destructors) over a fragment list, with
the comparator dispatch (slot 0xc8 CompareTimestamp, slot 0xd0
CompareWithoutTimestamp), the descending-seqnum search, the
upper-bound clamp and key() cache invalidation via the +0x98/+0xa0
shadow. Positions are (frag_index, seq_index). A None fragment marks
the list end. Paired end stores set both sequence indices to
len(seqnums). TopNext can leave the sequence index unchanged.

Bound to node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
"""

_MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # Pointer qwords (fragment list +0x68, upper-bound slice,
    # cache/second shared_ptr control blocks) read an exact-int
    # spelling wrapping to 0 as the same null as None; opaque
    # tokens stay live.
    return value is None or (type(value) is int
                             and value & _MASK64 == 0)


def _i32(value):
    # Comparator virtual calls return a 32-bit int in %eax, tested via
    # `test %eax,%eax` with signed branches (js/jle/jg).
    v = value & 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


# --- comparators -------------------------------------------------------

def memcmp(a, b):
    """Unsigned lexicographic byte compare, like C memcmp."""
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
        return 0


class ReverseBytewiseComparator:
    """The builtin reverse-bytewise comparator: slot 0xd0 is the
    negated memcmp, slot 0xc8 always returns 0."""

    timestamp_is_builtin = True

    def compare_without_timestamp(self, a, b):
        return reverse_memcmp(a, b)

    def compare_timestamp(self, a, b):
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
        self.start = start
        self.end = end
        self.seq_begin = seq_begin
        self.seq_end = seq_end

    def __repr__(self):
        return "Fragment(%r, %r, %d, %d)" % (
            self.start, self.end, self.seq_begin, self.seq_end)


class FragmentList:
    """The list at this+0x68: fragments, the seq array (descending
    within each fragment's range) and the parallel key array (16-byte
    Slice entries, one per seqnum index)."""

    def __init__(self, fragments, seqnums, keys):
        self.fragments = list(fragments)
        self.seqnums = list(seqnums)
        self.keys = list(keys)
        assert len(self.keys) == len(self.seqnums)
        for f in self.fragments:
            assert 0 <= f.seq_begin <= f.seq_end <= len(self.seqnums)
            for i in range(f.seq_begin, f.seq_end - 1):
                assert (self.seqnums[i] & _MASK64) >= (self.seqnums[i + 1] & _MASK64), (
                    "seqnums must descend within a fragment range")

    def __len__(self):
        return len(self.fragments)


class SharedPtr:
    """A minimal shared_ptr (ptr + _Sp_counted_base control block with
    32-bit use_count at +0x08 and 32-bit weak_count at +0x0c) for the
    destructor model (0x5f32a57..0x5f32b7a, 0x5f32bc7..0x5f32cf8)."""

    def __init__(self, obj, use=1, weak=1, on_dispose=None):
        self.obj = obj
        self.use = use & 0xFFFFFFFF
        self.weak = weak & 0xFFFFFFFF
        self.on_dispose = on_dispose
        self.disposed = False
        self.control_destroyed = False

    def _run_dispose(self, trace):
        self.disposed = True
        trace.append("dispose(%r)" % (self.obj,))
        if self.on_dispose is not None:
            self.on_dispose(self)

    def release(self, trace):
        """_M_release: the packed (use=1, weak=1) qword 0x100000001 fast
        path zeroes both dwords (movq $0x0, 0x8(%rbp)) before _M_dispose
        (vtable+0x10) and _M_destroy (vtable+0x18). Otherwise 32-bit
        use_count decrements; when old use == 1, cold 0x5d35070 invokes
        _M_dispose, then reloads and decrements 32-bit weak_count (+0x0c)
        and invokes _M_destroy only when reloaded old weak == 1."""
        use = self.use & 0xFFFFFFFF
        weak = self.weak & 0xFFFFFFFF
        if ((weak << 32) | use) == 0x100000001:
            self.use = 0
            self.weak = 0
            self._run_dispose(trace)
            self.control_destroyed = True
            trace.append("destroy_control(%r)" % (self.obj,))
            return True
        old_use = use
        self.use = (old_use - 1) & 0xFFFFFFFF
        if old_use == 1:
            self._run_dispose(trace)
            # 0x5d3508a: mov 0xc(%rbx),%eax reloads weak_count after _M_dispose.
            old_weak = self.weak & 0xFFFFFFFF
            self.weak = (old_weak - 1) & 0xFFFFFFFF
            if old_weak == 1:
                self.control_destroyed = True
                trace.append("destroy_control(%r)" % (self.obj,))
            return True
        trace.append("decrement(%r -> %d)" % (self.obj, self.use))
        return False


# --- the iterator ------------------------------------------------------

TYPE_RANGE_DELETION = 0x0F


def pack_sequence_and_type(seq, typ):
    """PackSequenceAndType: (seq << 8) | type, little-endian u64.

    The packed word is 56 bits of sequence above an 8-bit type, so
    both fields are read at that native width: bits above bit 55 of
    ``seq`` and above bit 7 of ``typ`` never reach the trailer (a
    wide spelling wraps inside its field instead of overflowing
    the 8-byte encoding or spilling into the sequence).
    """
    packed = ((seq & ((1 << 56) - 1)) << 8) | (typ & 0xFF)
    return packed.to_bytes(8, "little")


class FragmentedRangeTombstoneIterator:
    """The 0xc8-byte iterator. `frag` is a fragment index or None
    (the fragment pointer is the list end); `seq_idx` is an index
    into the seq array. The shadow (+0x98/+0xa0) records the position
    at which key() was last built."""

    def __init__(self, frag_list, comparator, read_seq, upper_bound=None,
                 arg6=0, from_cache=False, cache_ptr=None, second_ptr=None):
        # 0x5f31444 and 0x5f3167e read the bounds unconditionally.
        # Reject an unmapped list here. Valid() has its own null check.
        if _is_null_qword(frag_list):
            raise ValueError("iterator construction requires a fragment list")
        # Only the cache constructor clears a pointer to an empty slice
        # before storing it at +0x80 (0x5f31670..0x5f31699).
        if from_cache and (_is_null_qword(upper_bound) or len(upper_bound) == 0):
            upper_bound = None
        self.frag_list = frag_list
        self.comparator = comparator
        self.read_seq = read_seq
        self.upper_bound = upper_bound
        self.arg6 = arg6
        self.cache_ptr = cache_ptr
        self.second_ptr = second_ptr
        # Both Ctor A (0x5f31444..0x5f31459: movdqu 0x18(%r12),%xmm0;
        # movlpd 0x8(%r12),%xmm0) and Ctor B (0x5f3167e..0x5f316af)
        # initialize (frag_end, seq_end) in both +0x88/+0x90 and the
        # +0x98/+0xa0 shadow.
        self.frag = None
        self.seq_idx = len(frag_list.seqnums)
        self.shadow_frag = self.frag
        self.shadow_seq_idx = self.seq_idx
        self.cached_key = b""
        self._key_cache_heap = False  # +0xa8 still the inline buffer +0xb8
        self.destroyed = False

    # -- position helpers ------------------------------------------------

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
        read_seq = self.read_seq & _MASK64
        lo = begin
        n = end - begin
        while n > 0:
            half = n // 2
            mid = lo + half
            # 0x5f317d2 / 0x5f31a9a / 0x5f31d2a / 0x5f31f22 / 0x5f32192 /
            # 0x5f325b2: unsigned 64-bit `cmp %reg, 0x70(%reg); jae`.
            if read_seq >= (seqs[mid] & _MASK64):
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
            # 0x5f31763: `test %eax,%eax; js` tests signed 32-bit return < 0.
            if _i32(cmp(key, frags[mid].end)) < 0:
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
            # 0x5f31a22: `test %eax,%eax; js` tests signed 32-bit return < 0.
            if _i32(cmp(key, frags[mid].start)) < 0:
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
        if _is_null_qword(self.upper_bound) or len(self.upper_bound) == 0:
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
            # 0x5f31946 / 0x5f31c54 / 0x5f31e56 / 0x5f3206b / 0x5f322b4 /
            # 0x5f326eb: `test %eax,%eax; jle` tests signed 32-bit return <= 0.
            if _i32(cmp(keys[mid], self.upper_bound)) <= 0:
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
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return False
        self._search_and_clamp(self.frag)
        return True

    def _step_back(self):
        """Step to the previous fragment, re-searching its seqnums
        and clamping. Returns False when the end position is reached
        (at the first fragment)."""
        if self.frag == 0:
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return False
        self.frag -= 1
        self._search_and_clamp(self.frag)
        return True

    # -- the positioning methods -----------------------------------------

    def valid(self):
        return (not _is_null_qword(self.frag_list)
                and self.frag is not None
                and not getattr(self, "destroyed", False))

    def seek_to_first(self):
        if len(self.frag_list.fragments) == 0:
            self._set_end(0)
            return
        self.frag = 0
        self.seq_idx = 0

    def seek_to_last(self):
        # 0x5f2ee78..0x5f2ee8a: movdqu 0x18(%rax),%xmm0; movlpd 0x8(%rax),%xmm0;
        # paddq [-0x30, -0x08],%xmm0 sets (frag_end - 1, seq_end - 1).
        # The 34-byte body has no branch: on an empty list the position
        # is one entry before the array (index -1), not the list end, so
        # Valid() (0x5f2e903: +0x88 != frag_end) reports true.
        self.frag = len(self.frag_list.fragments) - 1
        self.seq_idx = len(self.frag_list.seqnums) - 1

    def seek_to_covering_tombstone(self, key):
        frags = self.frag_list.fragments
        if len(frags) == 0:
            self._set_end(len(self.frag_list.seqnums))
            return
        j = self._first_frag_end_gt(key)
        if j >= len(frags):
            self._set_end(len(self.frag_list.seqnums))
            return
        self.frag = j
        self._search_and_clamp(j)

    def seek_for_prev_to_covering_tombstone(self, key):
        frags = self.frag_list.fragments
        if len(frags) == 0:
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return
        j = self._first_frag_start_gt(key)
        if j == 0:
            # 0x5f31b20..0x5f31b3a: movdqu 0x18(%rdi),%xmm0 loads
            # (seq_base, seq_end) and movlpd 0x8(%rdi),%xmm0 replaces
            # the low qword with frag_end, leaving (frag_end, seq_end)
            # stored to both +0x88 and the +0x98 shadow.
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return
        self.frag = j - 1
        self._search_and_clamp(j - 1)

    def scan_forward_to_visible_tombstone(self):
        lower = self.arg6 & _MASK64
        while True:
            if self.frag is None:
                return
            frag = self.frag_list.fragments[self.frag]
            if self.seq_idx == frag.seq_end:
                if not self._advance_forward():
                    return
                continue
            # 0x5f31ccd: unsigned 64-bit `cmp %rcx,(%rsi); jae`.
            if (self.frag_list.seqnums[self.seq_idx] & _MASK64) >= lower:
                return
            if not self._advance_forward():
                return

    def scan_backward_to_visible_tombstone(self):
        lower = self.arg6 & _MASK64
        while True:
            if self.frag is None:
                return
            frag = self.frag_list.fragments[self.frag]
            if self.seq_idx == frag.seq_end:
                if not self._step_back():
                    return
                continue
            # 0x5f3213d: unsigned 64-bit `cmp %r15,(%rsi); jae`.
            if (self.frag_list.seqnums[self.seq_idx] & _MASK64) >= lower:
                return
            if not self._step_back():
                return

    def seek_to_top_first(self):
        if len(self.frag_list.fragments) == 0:
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return
        self.frag = 0
        self._search_and_clamp(0)
        self.scan_forward_to_visible_tombstone()

    def seek_to_top_last(self):
        frags = self.frag_list.fragments
        if len(frags) == 0:
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return
        self.frag = len(frags) - 1
        self._search_and_clamp(len(frags) - 1)
        self.scan_backward_to_visible_tombstone()

    def seek(self, key):
        if len(self.frag_list.fragments) == 0:
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return
        self.seek_to_covering_tombstone(key)
        self.scan_forward_to_visible_tombstone()

    def seek_for_prev(self, key):
        if len(self.frag_list.fragments) == 0:
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return
        self.seek_for_prev_to_covering_tombstone(key)
        self.scan_backward_to_visible_tombstone()

    def top_next(self):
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
        # 0x5f32740: `cmp (%rdi),%rax; je` tests only frag == frag_begin.
        # There is no frag_end check, so the end position steps back to
        # the last fragment (0x5f32751: lea -0x30(%rax),%r9); on an empty
        # list the end is frag_begin and takes the je.
        if self.frag is None:
            self.frag = len(self.frag_list.fragments)
        if self.frag == 0:
            # 0x5f327e8..0x5f32800: movdqu 0x18(%rdi),%xmm0;
            # movlpd 0x8(%rdi),%xmm0 -> (frag_end, seq_end) stored to
            # both +0x88 and the +0x98 shadow.
            self._set_end(len(self.frag_list.seqnums), update_shadow=True)
            return
        self.frag -= 1
        self._search_and_clamp(self.frag)
        self.scan_backward_to_visible_tombstone()

    def next(self):
        if self.frag is None:
            return
        frag = self.frag_list.fragments[self.frag]
        self.seq_idx += 1
        if self.seq_idx == frag.seq_end:
            self.frag += 1
            if self.frag >= len(self.frag_list.fragments):
                self.frag = None

    def prev(self):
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
        if self.frag is None:
            return self.cached_key
        if self.seq_idx == len(self.frag_list.seqnums):
            return self.cached_key
        if (self.frag, self.seq_idx) == (self.shadow_frag, self.shadow_seq_idx):
            return self.cached_key
        frag = self.frag_list.fragments[self.frag]
        seq = self.frag_list.seqnums[self.seq_idx]
        self.cached_key = frag.start + pack_sequence_and_type(seq, TYPE_RANGE_DELETION)
        # 0x5eba9e0 / 0x5eba9f4 clear only the size and the first byte, so
        # the append reuses the +0xa8 buffer: once heap, it stays heap.
        if len(self.cached_key) > 15:
            self._key_cache_heap = True
        self.shadow_frag = self.frag
        self.shadow_seq_idx = self.seq_idx
        return self.cached_key

    def value(self):
        if self.frag is None:
            return b""
        return self.frag_list.fragments[self.frag].end

    def slot11_user_key(self):
        """The shared slot-11 accessor: key() minus the 8-byte
        internal-key trailer."""
        k = self.key()
        return k[:-8] if len(k) >= 8 else b""

    def status(self):
        return "OK"

    def next_and_get_result(self):
        """NextAndGetResult: Next, then Valid, then key() into the
        result (key Slice at +0x0/+0x8, a u16 0 at +0x10). When Valid
        is false the je at 0x5df7d01 skips all three stores, so the
        result is left unwritten (None here)."""
        self.next()
        valid = self.valid()
        result = {"key": None, "extra_u16": None, "valid": valid}
        if valid:
            result["key"] = self.key()
            result["extra_u16"] = 0
        return result

    def max_covering_tombstone_seqnum(self, key):
        self.seek_to_covering_tombstone(key)
        if not self.valid():
            return 0
        frag = self.frag_list.fragments[self.frag]
        if self.seq_idx == frag.seq_end:
            return 0
        # 0x5f32992..0x5f329a0 / 0x5f329f0..0x5f32a03: calls
        # CompareWithoutTimestamp(frag.start, key) and returns 0 on signed
        # 32-bit `test %eax,%eax; jg` (> 0).
        if _i32(self.comparator.compare_without_timestamp(frag.start, key)) > 0:
            return 0
        return self.frag_list.seqnums[self.seq_idx] & _MASK64

    # -- destructor ---------------------------------------------------------

    def key_cache_is_heap(self):
        """The cached-key string is heap-allocated once it outgrows
        the 15-byte inline buffer (libstdc++ SSO). D1/D0 compare the
        +0xa8 data pointer with the inline buffer (0x5f32a39), not the
        current size, so a later shorter key does not undo it."""
        return self._key_cache_heap

    def destroy(self, delete_self=False):
        """D1 (delete_self=False) / D0 (delete_self=True). Returns the
        operation trace."""
        trace = ["reset_vtable"]
        if self.key_cache_is_heap():
            trace.append("free_key_cache_heap")
        # Detach both slots before releasing: a raising on_dispose
        # must not strand the second pointer or leave the cache
        # slot live for a retry to release a second time.
        cache_ptr, second_ptr = self.cache_ptr, self.second_ptr
        self.cache_ptr = None
        self.second_ptr = None
        try:
            if not _is_null_qword(cache_ptr):
                cache_ptr.release(trace)
        finally:
            if not _is_null_qword(second_ptr) \
                    and second_ptr is not cache_ptr:
                second_ptr.release(trace)
            self.destroyed = True
        trace.append("reset_base_vtable")
        trace.append("cleanable_do_cleanup")
        if delete_self:
            trace.append("operator_delete_this_0xc8")
        self.destroyed = True
        return trace
