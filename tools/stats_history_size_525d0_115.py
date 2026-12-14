"""Model of node #115 in-memory stats history size, 0x5d525d0 (RE-001).

The routine estimates the byte size of an in-memory stats history
held by a database object, and its two call sites log the result as
"[Pre-GC] In-memory stats history size: %zu bytes, slice count: %zu"
and the matching "[Post-GC]" line while a trim loop erases the
oldest slices until the estimate falls under a limit.

Pinned layout (see
research/work-items/RE-001-stats-history-size-525d0-115/):

- Database object: the history map header is embedded at +0xca8
  (color +0xca8, parent +0xcb0, leftmost +0xcb8, rightmost +0xcc0)
  with the slice count at +0xcc8. The routine reads only +0xcb8
  (the oldest slice node) and +0xcc8 (the slice count).
- Outer node (0x58 bytes): RB node base +0x00..+0x1f, ordered key
  at +0x20, an unpinned 8-byte field at +0x28, and an embedded
  RB-tree header at +0x30 (color +0x30, parent +0x38, leftmost
  +0x40, rightmost +0x48) with its entry count at +0x50. The
  routine walks the embedded tree of the OLDEST outer node only:
  first entry = [oldest + 0x40], end sentinel = oldest + 0x30.
- Inner entry: RB node base +0x00..+0x1f, key string at +0x20
  (data pointer +0x20, size +0x28, inline buffer / capacity
  +0x30). The routine reads only the data pointer and the
  +0x30 slot: data == entry + 0x30 means the string is stored
  inline (SSO); otherwise +0x30 holds the heap capacity.

Pinned arithmetic, reproduced exactly:

- Slice count zero returns 48 (0x30), not zero.
- Otherwise the result is slice_count * (56 + sum over the oldest
  slice's entries), where each entry contributes 55 when its key
  string is SSO, or capacity + 40 when it is heap-allocated.
  The constants decompose as 55 = 40 + 15 (the SSO buffer holds
  at most 15 bytes), which is recorded as inference: the binary
  only shows the constants 55 and 40, not the decomposition.

The model does not guess why the estimate multiplies the oldest
slice's sum by the slice count instead of summing every slice;
it reproduces the observed arithmetic, and the packet records
that reading as an open question. The trim loop below mirrors
the single consumer: log the Pre-GC line, erase the oldest
slice while the estimate exceeds the limit and slices remain,
then log the Post-GC line.
"""

FILE_STRING = "db/db_impl/db_impl.cc"
PRE_GC_FORMAT = "[%s:976] [Pre-GC] In-memory stats history size: %zu bytes, slice count: %zu"
POST_GC_FORMAT = "[%s:985] [Post-GC] In-memory stats history size: %zu bytes, slice count: %zu"

EMPTY_RESULT = 0x30
BASE_PER_SLICE = 0x38
SSO_ENTRY = 0x37
HEAP_FIXED = 0x28
SSO_CAPACITY = 15
MASK64 = (1 << 64) - 1


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


class Entry:
    """One entry of a slice's embedded map: a key string."""

    def __init__(self, sso, capacity=0):
        if type(sso) is not bool:
            raise ValueError("sso must be an exact bool")
        self.sso = sso
        if not self.sso:
            if type(capacity) is not int or capacity < 0:
                raise ValueError("heap capacity must be a non-negative int")
            self.capacity = capacity
        else:
            # An SSO string's +0x30 slot holds buffer bytes, not a
            # capacity; the binary never reads a capacity for it.
            self.capacity = None

    def contribution(self):
        if type(self) is not Entry:
            raise ValueError("entry is not an exact Entry")
        if type(self.sso) is not bool:
            raise ValueError("sso must be an exact bool")
        if self.sso:
            return SSO_ENTRY
        # mov 0x30(%rdi),%rax / lea 0x28(%rbx,%rax,1),%rbx at
        # 0x5d52612/0x5d52616: the capacity is a qword and the
        # accumulator addition wraps mod 2**64.
        # Re-read exact: a capacity mutated after construction
        # must not alias 1 through a bool/float spelling. The SSO
        # arm above never reads capacity at all.
        return ((_exact(self.capacity, "capacity") + HEAP_FIXED)
                & MASK64)


class Slice:
    """One outer node: an ordered list of inner entries."""

    def __init__(self, entries=()):
        if type(entries) not in (list, tuple):
            raise ValueError("entries is not an exact list/tuple")
        self.entries = list(entries)


class History:
    """The history object: outer nodes in key order, oldest first."""

    def __init__(self, slices=()):
        if type(slices) not in (list, tuple):
            raise ValueError("slices is not an exact list/tuple")
        self.slices = list(slices)

    @property
    def slice_count(self):
        if type(self) is not History or type(self.slices) is not list:
            raise ValueError("history is not an exact History/list")
        return len(self.slices)


def oldest_slice_sum(history):
    """56 plus the per-entry sum over the oldest slice's entries."""
    if type(history) is not History:
        raise ValueError("history is not an exact History")
    # slice_count validates the exact History and slices list; an
    # empty history reads no slice, and only the oldest slice's
    # entries are walked (later slices stay unread).
    if history.slice_count == 0:
        return BASE_PER_SLICE
    oldest = history.slices[0]
    if type(oldest) is not Slice or type(oldest.entries) is not list:
        raise ValueError("oldest slice is not an exact Slice/list")
    total = BASE_PER_SLICE
    for entry in oldest.entries:
        # add $0x37,%rbx (0x5d5263d) and the heap lea above both
        # accumulate in the qword %rbx, wrapping mod 2**64.
        total = (total + entry.contribution()) & MASK64
    return total


def stats_history_size(history):
    """The routine's return value, exactly as the binary computes it."""
    if type(history) is not History:
        raise ValueError("history is not an exact History")
    count = history.slice_count
    if count == 0:
        return EMPTY_RESULT
    # mov %rbp,%rax / imul %rbx,%rax at 0x5d52628/0x5d5262b:
    # the slice-count product is a qword and wraps mod 2**64.
    return ((count & MASK64) * oldest_slice_sum(history)) & MASK64


def pre_gc_log_line(history):
    size = stats_history_size(history)
    return "[%s:976] [Pre-GC] In-memory stats history size: %d bytes, slice count: %d" % (
        FILE_STRING, size, history.slice_count)


def post_gc_log_line(history):
    size = stats_history_size(history)
    return "[%s:985] [Post-GC] In-memory stats history size: %d bytes, slice count: %d" % (
        FILE_STRING, size, history.slice_count)


def trim_history(history, limit):
    """Mirror the consumer: Pre-GC log, erase oldest slices while
    the estimate exceeds limit and slices remain, Post-GC log.
    Returns the two log lines; history is mutated in place."""
    # The limit is a qword bound: validate before logging/erasing.
    limit = _exact(limit, "limit")
    lines = [pre_gc_log_line(history)]
    while history.slices and stats_history_size(history) > limit:
        history.slices.pop(0)
    lines.append(post_gc_log_line(history))
    return lines
