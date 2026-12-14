"""Model of node #115 selector dispatch 0x5f6a820 (RE-001).

The dispatch is the callee the index selector 0x5f6c2a0 tail-jumps to
(the selector is pinned by the RE-001 later-group predicate item; this
item pins the dispatch body itself). It answers, for one level-files
brief and one user-key range, whether any file in the brief overlaps
the range: 1 means some file overlaps, 0 means none does (one arm-B
sub-case returns the flag itself, see below).

Native arguments, mirrored here:
  flag     -- sil: 0 selects the linear-scan arm; any nonzero value
              selects the find arm.
  count    -- the qword at brief+0 (re-read at every loop bound check
              in the native code; the model treats it as stable across
              one call, as the sibling models do).
  entries  -- the file array at brief+8; entry i is 80 bytes. Only two
              key fields are read, each a (data, size) pair: key A at
              entry+0x30/+0x38 and key B at entry+0x40/+0x48. A key's
              compared form is the user slice (data, size - 8) with
              wrapping 64-bit subtraction.
  smallest -- rcx: pointer to the range-start slice (data, length),
              or None for a null pointer.
  largest  -- r8: pointer to the range-end slice (data, length),
              or None for a null pointer.
  compare  -- oracle(a, b) -> int for two slice values (data, length).
              The native code reaches one of two callees (a fast route
              through the sub-object at comparator+0x20 when the user
              comparator's vtable slot +0xd0 holds the adapter thunk
              0x5d48410, else that slot itself with arguments
              (comparator, a, 1, b, 1)); both compute the same
              comparison, so the model takes the result as one oracle
              input, exactly the stance the sibling items take for
              their callees.
  find     -- oracle(built) -> int, used only on the find arm with a
              non-null range start. built is the exact byte string the
              native key builder produces (see _build); the returned
              value is taken at 32 bits and zero-extended, as the
              native code does.

Raises LengthError when the key builder's capacity guard trips
(a slice length above 0x3fffffffffffffff minus the current size).
"""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1

FOOTER_PACKED = 0x00FFFFFFFFFFFFFF  # 0x5f6a951, stored at record+0x10
FOOTER_TAG = 0x16               # byte the caller loads from rodata 0x9702ab
STRING_MAX = 0x3FFFFFFFFFFFFFFF  # the builder's capacity constant


class LengthError(Exception):
    """The key builder's length guard tripped (native: length_error)."""


def _exact(value, name, mask):
    if type(value) is not int:
        raise ValueError("%s must be an integer" % name)
    return value & mask


def _exact_pair(value, name):
    """Read a (data, size) pair exactly: a plain 2-tuple whose data
    is plain bytes (a list/generator pair or a bytes subclass is
    not the stored slice shape)."""
    if type(value) is not tuple or len(value) != 2:
        raise ValueError("%s is not an exact pair: %r" % (name, value))
    if type(value[0]) is not bytes:
        raise ValueError("%s data is not exact bytes: %r"
                         % (name, value[0]))
    return value


def user_slice(key):
    """(data, size) entry key -> compared slice (data, size - 8 wrapping)."""
    data, size = _exact_pair(key, "entry key")
    # Entry key sizes are qwords (+0x38/+0x48).
    return (data, (_exact(size, "entry key size", MASK64) - 8) & MASK64)


def _slice(value):
    if value is None:
        return None
    data, length = _exact_pair(value, "slice")
    if type(length) is not int:
        raise ValueError("slice length must be an integer")
    # Slice lengths are qwords.
    return (data, length & MASK64)


def _build(smallest):
    data, length = _slice(smallest)
    if length > STRING_MAX:
        raise LengthError("slice length above builder capacity")
    if length > len(data):
        raise ValueError("slice length exceeds the supplied data")
    built = data[:length]
    footer = ((FOOTER_PACKED << 8) | FOOTER_TAG) & MASK64
    if 8 > STRING_MAX - len(built):
        raise LengthError("footer above builder capacity")
    return built + footer.to_bytes(8, "little")


class SelectorDispatch:
    def __init__(self, flag, count, entries, smallest, largest,
                 compare, find):
        """flag: esi (low byte selects the arm); count: brief+0 qword; entries: list
        of ((a_data, a_size), (b_data, b_size)); smallest/largest:
        (data, length) slice values or None; compare: oracle(a, b)->int;
        find: oracle(built_bytes)->int."""
        # flag (esi) and count (the qword at brief+0) are read in
        # run(), at dword/qword width respectively; storing them raw
        # keeps construction from validating before the native read.
        self.flag = flag
        self.count = count
        if type(entries) is not list:
            raise ValueError("entries is not an exact list: %r"
                             % (entries,))
        self.entries = list(entries)
        # Slice lengths are read (and masked) only by the arm that
        # actually reads each slice; storing them raw keeps a
        # malformed length on an unread slice from raising here,
        # matching the native read order.
        self.smallest = smallest
        self.largest = largest
        self.compare = compare
        self.find = find

    def _compare(self, left, right):
        # test eax and the sign-bit extraction at 0x5f6aa1d use
        # the signed low dword of the comparator result.
        result = _exact(self.compare(left, right), "compare result", MASK32)
        return result - (1 << 32) if result & (1 << 31) else result

    def _entry(self, index):
        if index < 0 or index >= len(self.entries):
            raise ValueError("entry index out of range: %d" % index)
        entry = self.entries[index]
        if type(entry) is not tuple or len(entry) != 2:
            raise ValueError("entry is not an exact pair: %r" % (entry,))
        return entry

    def _scan_arm(self):
        # sil == 0; count > 0 already established by run().
        if self.smallest is None:
            return self._null_start_arm()
        smallest = _slice(self.smallest)
        index = 0
        while True:
            key_a, key_b = self._entry(index)
            if self._compare(smallest, user_slice(key_b)) <= 0:
                if self.largest is None:
                    return 1
                if self._compare(_slice(self.largest),
                                 user_slice(key_a)) >= 0:
                    return 1
            index += 1
            if index >= self.count:
                return 0

    def _null_start_arm(self):
        # sil == 0, count > 0, smallest is null.
        if self.largest is None:
            return 1
        largest = _slice(self.largest)
        index = 0
        while True:
            key_a, _key_b = self._entry(index)
            if self._compare(largest, user_slice(key_a)) >= 0:
                return 1
            index += 1
            if index >= self.count:
                return 0

    def _find_arm(self):
        if self.smallest is None:
            index = 0
        else:
            built = _build(self.smallest)
            index = _exact(self.find(built), "find result", MASK32)
        self.count = _exact(self.count, "count", MASK64)
        if index >= self.count:
            return 0
        if self.largest is None:
            return self.flag
        key_a, _key_b = self._entry(index)
        result = self._compare(_slice(self.largest), user_slice(key_a))
        return 1 if result >= 0 else 0

    def run(self):
        self.flag = _exact(self.flag, "flag", MASK32)
        if self.flag & 0xff:
            return self._find_arm()
        self.count = _exact(self.count, "count", MASK64)
        if self.count == 0:
            return 0
        return self._scan_arm()
