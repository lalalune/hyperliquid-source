"""Model of the node #115 hash-table rehash at 0x5f0e520 (RE-001).

Window 0x5f0e520..0x5f0e65d (317 bytes), extracted from the
digest-verified work binary work/hl-node-115.bin. Packet:
research/work-items/RE-001-hash-rehash-115/.

Layout (this-relative, as observed in-window):
  +0x00  bucket-array pointer (old array on entry, new array on exit)
  +0x08  bucket count (old on entry, new count on exit)
  +0x10  list-head field (old head on entry, detached to 0, rebuilt)
  +0x28  field restored by the exception landing pad only (see below)
  +0x30  embedded single-bucket slot (the new array when count == 1)

Nodes form one global singly linked list via their +0x00 next field
and carry their hash code in +0x20. Bucket slots do NOT hold first
nodes: each slot holds the node PRECEDING the bucket's first node
(the "before" node). For a bucket whose first node is the list head,
the slot holds the address of the head field itself (+0x10) — the
HEAD sentinel below.

Literal in-window behavior, in order:
  1. count == 1: the embedded slot (+0x30) is cleared to 0 and used
     as the one-slot new array; no heap allocation happens.
  2. count >= 2**60: count in [2**60, 2**61) raises BadAlloc, count
     >= 2**61 raises BadArrayNewLength (the byte size count*8 would
     overflow). Otherwise a count*8-byte array is allocated and
     zeroed (operator new + memset).
  3. The old list is detached (head field zeroed) and every node is
     reinserted: bucket = hash % new_count (a 64-bit div; count 0
     with a non-empty list faults there, modelled as
     ZeroDivisionError). For an occupied bucket the node is spliced
     directly after the slot's before-node. For an empty bucket the
     node becomes the new list head, the slot takes the HEAD
     sentinel, and — only when the node has a successor — the slot
     of the most recently started bucket (initially bucket 0) is
     rewritten to this node; that bucket index is then updated to
     the current bucket. The occupied path does NOT update it.
  4. The old array is released with sized delete[] (old_count * 8
     bytes) unless the old array pointer equals the embedded slot
     address (+0x30); then the new count and array are installed.

Exception path (landing pad 0x5f0e630, covering the region from the
operator-new call through the install, per the decoded LSDA at
0x414a94): any exception there runs __cxa_begin_catch, copies *r12
into this+0x28, and rethrows. r12 is the new array once allocation
succeeded, and the original third argument when allocation itself
throws. The caller at 0x5f0e7e0 passes a pointer to the value of
this+0x28 saved before _M_need_rehash. We model the two size throws
and operator new failure. No later throwing operation is assumed.
"""

HEAD = object()
_NO_SNAPSHOT = object()

MASK64 = (1 << 64) - 1


class BadAlloc(Exception):
    """__throw_bad_allocv: count in [2**60, 2**61)."""


class BadArrayNewLength(Exception):
    """__throw_bad_array_new_lengthv: count >= 2**61."""


class Node:
    """One table node: hash code (+0x20) and next pointer (+0x00)."""

    def __init__(self, hash_code, nxt=None):
        self.hash_code = hash_code
        self.next = nxt

    def __repr__(self):
        return "Node(%r)" % (self.hash_code,)


class Table:
    """The table object. `buckets` slots hold HEAD, a Node, or None.

    `embedded` is True when `buckets` is the embedded single slot
    (installed by a previous count-1 rehash), which decides whether
    the old array is freed. `field_0x28` is untouched by the normal
    path; only the landing pad writes it.
    """

    def __init__(self, buckets, bucket_count, head,
                 embedded=False, field_0x28=None):
        self.buckets = buckets
        self.bucket_count = bucket_count
        self.head = head
        self.embedded = embedded
        self.field_0x28 = field_0x28


def _allocate_buckets(count):
    if count >= (1 << 61):
        raise BadArrayNewLength(count)
    if count >= (1 << 60):
        raise BadAlloc(count)
    return [None] * count


def rehash(table, new_count, saved_field_0x28=_NO_SNAPSHOT):
    """Rebuild the table, restoring the caller's snapshot on allocation failure.

    Two-argument callers supply no policy change to undo. An explicitly
    supplied None, like any opaque policy value, is a valid snapshot.
    """
    if type(table) is not Table:
        # Exact Table only: a subclass/duck table can spell the
        # embedded-slot flag (and head) through properties, so the
        # value deciding freed_old_array is not the stored flag.
        raise ValueError("table is not an exact Table")
    embedded = table.embedded
    if type(embedded) is not bool:
        # The embedded flag records whether buckets is the +0x30
        # single slot; it is a plain boolean, but truthiness lets
        # 1/"false" suppress the sized delete[] of the old array
        # and 0/None/[] free the embedded slot. Snapshot it here,
        # before allocation failure can restore field_0x28 or the
        # list is detached, and decide `freed` from the snapshot.
        raise ValueError(
            "embedded flag is not an exact bool")
    # The old array (+0x00) and its count (+0x08) decide the sized
    # delete[] (old_count * 8 bytes) and, with `embedded`, whether
    # it runs at all. Neither was read: a str/dict/list-subclass
    # buckets, a bool/float/subclass count, or a length disagreeing
    # with the count still returned freed_old_array over an array
    # that cannot exist, and embedded=True over a multi-slot array
    # suppressed the free of a heap array. Validate the layout
    # before allocation (so a bad layout also precedes the landing
    # pad's field_0x28 restore); the old slot contents stay unread,
    # as in-window. The count is a qword, read at qword width.
    buckets = table.buckets
    old_count = table.bucket_count
    if type(buckets) is not list:
        raise ValueError(
            "old buckets is not an exact list")
    if type(old_count) is not int:
        raise ValueError(
            "old bucket count is not an integer qword")
    if len(buckets) != old_count & MASK64:
        raise ValueError(
            "old bucket count does not match %d slots"
            % len(buckets))
    if embedded and len(buckets) != 1:
        raise ValueError(
            "embedded old array has %d slots, not the single +0x30 "
            "slot" % len(buckets))
    if type(new_count) is not int:
        # Exact int only: the count is a plain qword (this+0x08), but
        # an int subclass masks through its own __and__, so a spelling
        # of 2 can reach the count==1 embedded path and a spelling of
        # 2**61 can mask under the BadArrayNewLength threshold. Bool
        # is a subclass spelling and is refused by the same check.
        raise ValueError(
            "bucket count is not an integer qword")
    new_count &= MASK64
    if new_count == 1:
        new_buckets = [None]
        embedded_new = True
    else:
        try:
            # Inline the allocation: resolving it through the
            # module-level _allocate_buckets helper let a rebound
            # helper waive the BadAlloc/BadArrayNewLength size
            # thresholds (and the landing-pad restore below) and
            # install an array of the wrong length.
            if new_count >= (1 << 61):
                raise BadArrayNewLength(new_count)
            if new_count >= (1 << 60):
                raise BadAlloc(new_count)
            new_buckets = [None] * new_count
        except (BadAlloc, BadArrayNewLength, MemoryError):
            # At 0x5f0e63c R12 still points to the caller's saved qword.
            if saved_field_0x28 is not _NO_SNAPSHOT:
                table.field_0x28 = saved_field_0x28
            raise
        embedded_new = False

    # Collect and validate the old list before detaching it: a
    # non-integer hash code is otherwise discovered mid-loop, after
    # earlier nodes have been spliced and their next fields rewired
    # (losing the rest of the chain), and a cyclic list never
    # terminates the collection walk. Both are model-side guards,
    # like the distinct-key walk's cycle check; the binary faults or
    # loops on such state. Valid lists detach and reinsert exactly
    # as before, including the count-0 div fault after the detach.
    def _is_null_qword(value):
        # 0x5f0e57e / 0x5f0e59c / 0x5f0e5d7: test %rsi,%rsi treats 64-bit zero pointers as null.
        return value is None or (type(value) is int and (value & MASK64) == 0)

    nodes = []
    seen = set()
    cur = table.head
    while not _is_null_qword(cur):
        if type(cur) is not Node:
            # Exact Node only, like the exact Table above: a duck
            # or subclass node can spell hash_code/next through
            # properties, and a next setter that drops the splice
            # assignment left rehash returning success over a
            # chain that never took the splice. Refuse during
            # collection, before the list is detached.
            raise ValueError("node is not an exact Node")
        if id(cur) in seen:
            raise ValueError("node list does not terminate")
        seen.add(id(cur))
        # Read the hash code exactly once and snapshot it: the value
        # validated here must be the value bucketed below. A node
        # whose hash_code attribute changes between reads (e.g. a
        # property) would otherwise be bucketed by an unvalidated
        # second value -- or crash mid-loop, after the detach and
        # earlier splices have already rewired the chain this
        # pre-validation exists to protect.
        hash_code = cur.hash_code
        if type(hash_code) is not int:
            # Exact int only: the hash is a plain qword (node+0x20),
            # but an int subclass masks through its own __and__, so
            # the bucketed value (hash & MASK64) % new_count is not
            # the validated hash the snapshot above exists to pin.
            raise ValueError(
                "hash code is not an integer qword")
        nodes.append((cur, hash_code & MASK64))
        cur = cur.next

    # Detach the old list (this+0x10 = 0) and walk it in order.
    table.head = None

    prev_started = 0
    for node, hash_qword in nodes:
        if new_count == 0:
            raise ZeroDivisionError("hash %% 0: div faults in-window")
        bkt = hash_qword % new_count
        before = new_buckets[bkt]
        if before is not None:
            if before is HEAD:
                node.next = table.head
                table.head = node
            else:
                node.next = before.next
                before.next = node
        else:
            node.next = table.head
            table.head = node
            new_buckets[bkt] = HEAD
            if node.next is not None:
                new_buckets[prev_started] = node
            prev_started = bkt

    freed = not embedded
    table.buckets = new_buckets
    table.bucket_count = new_count
    table.embedded = embedded_new
    return {"freed_old_array": freed, "bucket_count": new_count,
            "embedded": embedded_new}
