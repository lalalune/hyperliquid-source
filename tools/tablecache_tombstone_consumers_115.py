"""Model of the TableCache range-tombstone consultation pinned by
RE-001-tablecache-tombstone-consumers-115 (node #115).

Two consumers consult the fragmented range tombstones through the
same shared update:

* ``TableCache::UpdateRangeTombstoneSeqnums`` (0x5f3d4f0): loops over
  a level range and, for every level whose bit is CLEAR in the
  combined mask, asks the fragmented iterator for the max covering
  tombstone seqnum and raises the cached max.
* ``TableCache::Get`` (0x5f40070): before the table lookup, gates on
  the cached max slot, the +0x35 skip flag and the slot-0x18
  canonical, then performs the same raise-and-refresh once.

The callee ``MaxCoveringTombstoneSeqnum`` (0x5f32900) is #3900's
ground and is modelled here by contract: seek the covering
tombstone, return 0 when invalid / at the range end / when the
fragment start key is greater than the key, else the seqnum at the
positioned pointer. The key-array entry identity (fragment start
key vs end key vs timestamp key) is open in #3900 and stays open
here: the model carries the Slice, it does not name it.
"""

NULL_STUB = "null_stub_0x5eba930"

MASK64 = (1 << 64) - 1


def _qword(value, label):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & MASK64

# The slot-0x18 canonical (the null-returning stub). A table reader
# whose slot 0x18 is this stub has no range tombstones to consult:
# CuckooTableReader (vtable 0x64d5e90) and PlainTableReader (vtable
# 0x64d6750) both install it. BlockBasedTable overrides the slot.


class Fragment:
    """One range-tombstone fragment: [start_key, end_key) with seqnums
    sorted DESCENDING and one 16-byte Slice entry per seqnum in the
    parallel key array."""

    def __init__(self, start_key, end_key, seqnums, key_entries):
        # Keys are exact integers in this model, seqnums/key_entries
        # plain sequences and each key entry a Slice (bytes): a str
        # key_entries was walked as its characters, so the covering
        # entry came back as one character of the spelling.
        if type(start_key) is not int or type(end_key) is not int \
                or start_key > end_key:
            raise ValueError("fragment keys must be ordered integers")
        if type(seqnums) not in (list, tuple) \
                or type(key_entries) not in (list, tuple) \
                or any(type(entry) is not bytes for entry in key_entries):
            raise ValueError("fragment arrays must be plain sequences "
                             "of seqnums and Slice entries")
        self.start_key = start_key
        self.end_key = end_key
        self.seqnums = list(seqnums)  # descending
        self.key_entries = list(key_entries)  # one Slice per seqnum
        self._validate()

    def _validate(self):
        # The seek returns the first seqnum at or below the read
        # seq, which is the max covering seqnum only while the
        # array stays descending, and the positioned index reads
        # the parallel key array: an unsorted or short parallel
        # array would report a non-max seqnum or index past the
        # key entries instead of refusing.
        if type(self.start_key) is not int \
                or type(self.end_key) is not int \
                or self.start_key > self.end_key \
                or type(self.seqnums) is not list \
                or type(self.key_entries) is not list \
                or any(type(entry) is not bytes
                       for entry in self.key_entries):
            raise ValueError("fragment shape is not the modelled one")
        if len(self.key_entries) != len(self.seqnums):
            raise ValueError(
                "fragment key entries must parallel its seqnums")
        seqs = [_qword(seq, "seqnum") for seq in self.seqnums]
        if any(seqs[i] < seqs[i + 1] for i in range(len(seqs) - 1)):
            raise ValueError("fragment seqnums must be descending")

    def __repr__(self):
        return "Fragment(%r, %r, %r)" % (
            self.start_key, self.end_key, self.seqnums)


class FragmentedTombstoneIterator:
    """Minimal iterator over a fragment list, modelling the
    MaxCoveringTombstoneSeqnum contract from #3900. The read seq
    (+0x70) is fixed at construction; each call re-seeks."""

    def __init__(self, fragments, read_seq):
        if type(fragments) not in (list, tuple) or any(
                type(frag) is not Fragment for frag in fragments):
            raise ValueError("fragments must be exact Fragment records")
        self.fragments = list(fragments)
        self.read_seq = read_seq
        self.seq_index = None  # index into the covering fragment's seqnums
        self.fragment = None

    def max_covering_seqnum(self, user_key):
        """Return (max_seqnum, seq_index, fragment) for user_key.

        0 when no fragment covers the key, when every seqnum in the
        covering fragment is above the read seq, or when the fragment
        start key is greater than the key.
        """
        if type(user_key) is not int:
            raise ValueError("user_key must be an exact integer")
        if type(self.fragments) is not list or any(
                type(frag) is not Fragment for frag in self.fragments):
            raise ValueError("fragments must be exact Fragment records")
        self.fragment = None
        self.seq_index = None
        # Scan every covering fragment and keep the highest seqnum
        # at or below the read seq: fragments may overlap and are
        # not promised in seqnum order, so stopping at the first
        # covering fragment reported its (lower) seqnum and paired
        # the cached max with that fragment's key entry instead of
        # the fragment holding the actual max covering tombstone.
        read_seq = _qword(self.read_seq, "read_seq")
        best = None
        first_covering = None
        for frag in self.fragments:
            if not (frag.start_key <= user_key < frag.end_key):
                continue
            if first_covering is None:
                first_covering = frag
            # Fields may have been mutated since construction.
            frag._validate()
            if frag.start_key > user_key:
                continue
            for i, raw_seq in enumerate(frag.seqnums):
                seq = _qword(raw_seq, "seqnum")
                if seq <= read_seq:
                    # Descending order: this is the fragment's max.
                    if best is None or seq > best[0]:
                        best = (seq, i, frag)
                    break
        if best is None:
            return (0, None, first_covering)
        self.seq_index = best[1]
        self.fragment = best[2]
        return best

    def covering_key_entry(self):
        """The key-array Slice at the positioned seqnum's index:
        (seq_ptr - seq_base) >> 3 gives the index, the 16-byte Slice
        at key_base + index * 16 is the entry. Returns None when the
        iterator is not positioned."""
        if self.fragment is None or self.seq_index is None:
            return None
        if type(self.fragment) is not Fragment \
                or type(self.seq_index) is not int \
                or not 0 <= self.seq_index < len(
                    self.fragment.key_entries):
            raise ValueError("iterator is not positioned on an entry")
        return self.fragment.key_entries[self.seq_index]


def _is_null_qword(value):
    # 0x5f3d51b / 0x5f3d5cd / 0x5f4016d / 0x5f40180 test 64-bit pointers against 0.
    return value is None or (type(value) is int and (value & 0xFFFFFFFFFFFFFFFF) == 0)


class CachedTombstoneState:
    """The per-record cached tombstone state both consumers update:
    a pointer cell holding the cached max covering seqnum (+0x1b0),
    the cached covering-key string (+0x190, None when the slot is
    null) and the has-covering-key flag byte (+0x198)."""

    def __init__(self, max_seqnum=0, covering_key=None):
        if not _is_null_qword(covering_key) and type(covering_key) is not bytes:
            raise ValueError("covering_key must be bytes or None")
        self.max_seqnum = _qword(max_seqnum, "max_seqnum")
        self.covering_key = None if _is_null_qword(covering_key) else covering_key  # None models a null string slot
        self.has_covering_key = False

    def raise_max(self, new_max, covering_entry):
        """Raise the cached max iff new_max is strictly greater; on a
        raise, refresh the covering-key string when the slot is
        non-null and set the flag byte. Returns True on a raise."""
        new_max = _qword(new_max, "new_max")
        self.max_seqnum = _qword(self.max_seqnum, "max_seqnum")
        if new_max <= self.max_seqnum:
            return False
        # Validate the refresh operands before the max store, so a
        # malformed entry cannot leave a raised max behind it.
        if covering_entry is not None \
                and type(covering_entry) is not bytes:
            raise ValueError("covering_entry must be bytes or None")
        if not _is_null_qword(self.covering_key) \
                and type(self.covering_key) is not bytes:
            raise ValueError("covering_key must be bytes or None")
        if type(self.has_covering_key) is not bool:
            raise ValueError("has_covering_key must be an exact bool")
        self.max_seqnum = new_max
        # Both consumers (TableCache::Get 0x5f40569..0x5f405b5 and
        # TableCache::UpdateRangeTombstoneSeqnums 0x5f3d5c6..0x5f3d609)
        # test the +0x190 covering-key string pointer for NULL and branch
        # past BOTH std::string::_M_replace and `movb $0x1, 0x198(...)`
        # when it is NULL, so has_covering_key stays False on a null slot.
        if not _is_null_qword(self.covering_key):
            if covering_entry is not None:
                self.covering_key = covering_entry
            self.has_covering_key = True
        return True


def build_iterator(slot_0x18, receiver, options):
    """The slot-0x18 iterator build both consumers use. When the
    slot is the null canonical, no iterator exists (the stub returns
    null); otherwise the slot's implementation builds one."""
    if type(slot_0x18) is str and slot_0x18 == NULL_STUB:
        return None
    if not callable(slot_0x18):
        raise ValueError("slot 0x18 must be the null stub or a builder")
    iterator = slot_0x18(receiver, options)
    if _is_null_qword(iterator):
        return None
    if type(iterator) is not FragmentedTombstoneIterator:
        raise ValueError("builder must return an exact iterator or None")
    return iterator


def update_range_tombstone_seqnums(levels, skip_mask, slot_0x18,
                                   receiver, options):
    """TableCache::UpdateRangeTombstoneSeqnums (0x5f3d4f0).

    levels: list of (level_index, CachedTombstoneState, level_key)
    in [start, end) order. skip_mask: integer whose set bits mark
    levels to SKIP (mask1 | mask2 | base+0xf08 in the binary). The
    iterator is built once via slot 0x18, re-seeks once per level
    with that level's key Slice, and is released via slot 0x8 at
    the end. Returns (levels_updated, iterator_built).
    """
    if type(slot_0x18) is str and slot_0x18 == NULL_STUB:
        return (0, False)
    # Validate the mask and level records before building the
    # iterator, so a malformed level cannot strand the build (or
    # an earlier level's raise) behind its refusal.
    skip_mask = _qword(skip_mask, "skip_mask")
    if type(levels) not in (list, tuple):
        raise ValueError("levels must be a plain sequence of records")
    for level in levels:
        if type(level) is not tuple or len(level) != 3:
            raise ValueError("level must be an exact "
                             "(index, state, key) record")
        level_index, state, level_key = level
        if type(level_index) is not int \
                or not 0 <= level_index < 64:
            raise ValueError("level_index must name a mask bit")
        if type(state) is not CachedTombstoneState:
            raise ValueError("level state must be exact cached state")
        if type(level_key) is not int:
            raise ValueError("level_key must be an exact integer")
    iterator = build_iterator(slot_0x18, receiver, options)
    if iterator is None:
        return (0, False)
    updated = 0
    for level_index, state, level_key in levels:
        if (skip_mask >> level_index) & 1:
            continue
        max_seq, _, _ = iterator.max_covering_seqnum(level_key)
        if state.raise_max(max_seq, iterator.covering_key_entry()):
            updated += 1
    # Slot 0x8 (deleting dtor) releases the iterator.
    return (updated, True)


def table_cache_get_tombstone_gate(state, user_key, skip_tombstones,
                                   slot_0x18, receiver, options):
    """The TableCache::Get tombstone consultation (0x5f40070,
    0x5f40176..0x5f405c2).

    Gate order, exactly as the binary applies it:
      1. cached max slot null (state is None) -> proceed, no consult
      2. +0x35 skip flag set -> proceed, no consult
      3. slot 0x18 is the null canonical -> proceed, no consult
      4. iterator build returns null -> proceed, no consult
      5. else consult, raise-and-refresh, release via slot 0x8,
         then proceed to the table Get.
    Returns (consulted, raised) where consulted says whether the
    iterator was built and MaxCoveringTombstoneSeqnum ran.
    """
    if _is_null_qword(state):
        return (False, False)
    if type(state) is not CachedTombstoneState:
        raise ValueError("state must be exact cached state or None")
    # The +0x35 flag is a byte: exact int/bool spellings read at
    # byte width, an int subclass cannot alias it through __and__.
    if type(skip_tombstones) not in (int, bool):
        raise ValueError("skip flag must be an exact integer")
    if skip_tombstones & 0xFF:
        return (False, False)
    iterator = build_iterator(slot_0x18, receiver, options)
    if iterator is None:
        return (False, False)
    max_seq, _, _ = iterator.max_covering_seqnum(user_key)
    raised = state.raise_max(max_seq, iterator.covering_key_entry())
    return (True, raised)


def covering_key_index(seq_ptr_offset, seq_base_offset):
    """The fragment-index arithmetic both consumers use to find the
    key-array entry for the returned seqnum:
    (seq_ptr - seq_base) >> 3 gives the seqnum index; the entry is
    the 16-byte Slice at key_base + index * 16."""
    seq_ptr_offset = _qword(seq_ptr_offset, "seq_ptr_offset")
    seq_base_offset = _qword(seq_base_offset, "seq_base_offset")
    if seq_ptr_offset < seq_base_offset:
        raise ValueError("seq pointer is below the seqnum base")
    if (seq_ptr_offset - seq_base_offset) % 8:
        # The pointer walks 8-byte seqnums: an unaligned offset
        # truncated into the previous entry's index.
        raise ValueError("seq pointer is not seqnum-aligned")
    return (seq_ptr_offset - seq_base_offset) >> 3
