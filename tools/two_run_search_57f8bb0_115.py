"""Model of the node #115 two-run search routine at 0x57f8bb0.

The routine is a binary search over 40-byte records keyed by
each record's first qword, where the records form one logical
sorted sequence stored in two physical runs of one buffer:

  * run A: physical indices [start, start + skip)
  * run B: physical indices [0, len1)

with, in u64 arithmetic,

  start = f2 - f0   if f2 >= f0   else   f2
  skip  = f0 - start
  len1  = f3 - skip

The four descriptor words are read from the caller's struct at
+0x0 (f0), +0x8 (buffer base), +0x10 (f2) and +0x18 (f3); the
key is the qword pointed to by the second argument.

Search order is exact:

  * f3 == 0: return (1, 0) without reading any record.
  * f3 <= skip (run B empty, or the wrapped length borrows):
    search run A only, with length f3, and return its local
    result unchanged.
  * Otherwise compare the key against record 0 (the first
    record of run B):
      - equal: return (0, skip);
      - record 0 greater: the key can only belong to run A;
        if skip == 0 return (1, 0), else search run A with
        length skip and return its local result unchanged;
      - record 0 smaller: binary-search run B and return
        (flag, skip + local index).

Each segment search is the binary's own loop, transcribed
operation for operation, and returns flag 0 for an exact match
and flag 1 otherwise; the index is the match position or the
insertion position that keeps the logical sequence sorted.
The pair (flag, index) is returned in (rax, rdx).

Raw descriptor words, record keys and the search key are read
at native qword width (modulo 2**64); on inputs whose field
arithmetic would make the binary
read outside the supplied record list it raises IndexError
from the list access, mirroring that such inputs are outside
the modelled domain. What f0/f2/f3 denote in the caller's
terms is not modelled; only the arithmetic above is.
"""

MASK = (1 << 64) - 1


def _word(name, value):
    # Descriptor words, record keys and the search key are exact
    # qwords: bool and int-subclass spellings refuse, since a
    # subclass __and__ could spell the word as a different value
    # (e.g. an f3 of 8 reading as the empty descriptor 0).
    if type(value) is not int:
        raise ValueError("%s is not a u64 word: %r" % (name, value))
    return value & MASK


class _LazyKeys:
    """Record keys masked only when the search actually reads them.

    The f3 == 0 arm returns without reading any record, and a
    segment search reads only the records it probes, so a
    bool/non-integer key in an unread record must not raise.
    """

    def __init__(self, keys):
        self._keys = keys

    def __getitem__(self, index):
        return _word("record key", self._keys[index])


def _search_from_zero(keys, length, key):
    """Search physical indices [0, length); the phase-1 loop."""
    lo = 0
    size = length
    if size != 1:
        while True:
            saved = lo
            half = size >> 1
            lo = (lo + half) & MASK
            if keys[lo] > key:
                lo = saved
            size -= half
            if size <= 1:
                break
    elem = keys[lo]
    if elem == key:
        return (0, lo)
    if elem < key:
        lo = (lo + 1) & MASK
    return (1, lo)


def _search_from_base(keys, base, length, key):
    """Search physical indices [base, base + length); the
    phase-2 loop; the returned index is local to the run."""
    lo = 0
    size = length
    if size != 1:
        while True:
            saved = lo
            half = size >> 1
            lo = (lo + half) & MASK
            if keys[base + lo] > key:
                lo = saved
            size -= half
            if size <= 1:
                break
    elem = keys[base + lo]
    if elem == key:
        return (0, lo)
    if elem < key:
        lo = (lo + 1) & MASK
    return (1, lo)


def _pinned(name, expected):
    # MASK is the qword width every descriptor word, record key and
    # search key is read at in the 0x57f8bb0 two-run search, and the
    # width the start/skip/index arithmetic wraps at: rebound or
    # deleted, another word width passed as the recorded search.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK', 0xffffffffffffffff)

def two_run_search(f0, f2, f3, keys, key):
    """Return (flag, index) for the descriptor words f0/f2/f3,
    the physical record keys (first qword of each 40-byte
    record, by physical index) and the search key."""
    _pinned_constants()
    f0 = _word("f0", f0)
    f2 = _word("f2", f2)
    f3 = _word("f3", f3)
    key = _word("key", key)
    if f3 == 0:
        return (1, 0)
    # keys is the physical record array: bytes would be searched
    # as its byte values, a dict by integer key and a str by
    # character, none of which is a record's first qword. Checked
    # after the empty arm, which reads no record. Identity, not
    # membership: `type(keys) in (list, tuple)` compares with
    # ==, so a list subclass whose metaclass __eq__ lies would
    # pass and its __getitem__ could spell record keys other
    # than the stored ones.
    if type(keys) is not list and type(keys) is not tuple:
        raise ValueError("keys must be an exact list/tuple: %r" % (keys,))
    keys = _LazyKeys(keys)
    start = (f2 - f0) & MASK if f2 >= f0 else f2
    # Run A is [start, start + skip) with skip = f0 - start, so it
    # ends at f0. A head word past 2*f0 spells start > f0: run A
    # would run backwards from past the ring end, and the wrapped
    # skip instead searches [start, start + f3), fabricating
    # matches from records the ring never holds (or dying with a
    # raw list IndexError when the list ends before start). No
    # ring producer spells a head offset past the end its run
    # wraps at, so refuse it. The empty arm above reads no
    # record and keeps its (1, 0) return for such descriptors.
    if start > f0:
        raise ValueError(
            "descriptor start %d past ring end %d" % (start, f0))
    skip = (f0 - start) & MASK
    if f3 <= skip:
        return _search_from_base(keys, start, f3, key)
    len1 = f3 - skip
    head = keys[0]
    if head == key:
        return (0, skip)
    if head > key:
        if skip == 0:
            return (1, 0)
        return _search_from_base(keys, start, skip, key)
    flag, index = _search_from_zero(keys, len1, key)
    return (flag, (skip + index) & MASK)
