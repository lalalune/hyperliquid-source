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


def _validate_table(table):
    """Refuse a table record the binary's layout cannot spell.

    The table fields are plain memory: +0x00 the bucket-array
    pointer, +0x08 the bucket count qword, +0x10 the list head,
    and the embedded-slot state is the +0x00 pointer equalling
    this+0x30. A duck-typed table or node, a flag spelling such
    as 0.0 or "no" aliasing the embedded state, a bool/float/str
    old count, or a bucket array whose length disagrees with
    the count (the sized delete[] reads count*8 bytes) is not a
    state the window can hold. Validating here, before the
    allocation and the detach, also means a node whose ``next``
    cannot be stored is refused before any splice rewires the
    chain instead of faulting halfway through the rebuild.
    The old slots' contents are never read by the window, so
    only the array's shape is gated, not its entries.
    Returns the validated (node, hash_qword) list in list order.
    """
    if type(table) is not Table:
        raise ValueError("table must be an exact Table")
    if type(table.embedded) is not bool:
        raise ValueError(
            "embedded flag %r is not a boolean state" % (table.embedded,))
    if type(table.bucket_count) is not int:
        raise ValueError(
            "old bucket count %r is not an integer qword"
            % (table.bucket_count,))
    if type(table.buckets) is not list:
        raise ValueError("bucket array must be an exact list")
    if len(table.buckets) != table.bucket_count & MASK64:
        raise ValueError("bucket array length disagrees with the count")
    nodes = []
    seen = set()
    cur = table.head
    while cur is not None:
        if not isinstance(cur, Node):
            raise ValueError("list node must be a Node")
        if id(cur) in seen:
            raise ValueError("node list does not terminate")
        seen.add(id(cur))
        # Read the hash code exactly once and snapshot it: the value
        # validated here must be the value bucketed below.
        hash_code = cur.hash_code
        if type(hash_code) is not int:
            # Exact int only: the hash is a plain qword (node+0x20),
            # but an int subclass masks through its own __and__, so
            # the bucketed value (hash & MASK64) % new_count is not
            # the validated hash the snapshot above exists to pin.
            raise ValueError(
                "hash code %r is not an integer qword" % (hash_code,))
        # Snapshot the link once and prove it storable before the
        # detach: the splice below stores through ``next``, so a
        # node whose link cannot be stored (or whose store
        # transforms the value) would otherwise fault or rewire
        # wrongly halfway through the rebuild. Writing the
        # snapshotted link back is idempotent for a plain node.
        link = cur.next
        try:
            cur.next = link
        except Exception:
            raise ValueError("node link is not storable")
        if cur.next is not link:
            raise ValueError("node link store does not hold its value")
        nodes.append((cur, hash_code & MASK64))
        cur = link
    return nodes


def rehash(table, new_count, saved_field_0x28=_NO_SNAPSHOT):
    """Rebuild the table, restoring the caller's snapshot on allocation failure.

    Two-argument callers supply no policy change to undo. An explicitly
    supplied None, like any opaque policy value, is a valid snapshot.
    """
    if type(new_count) is not int:
        # Exact int only: the count is a plain qword (this+0x08), but
        # an int subclass masks through its own __and__, so a spelling
        # of 2 can reach the count==1 embedded path and a spelling of
        # 2**61 can mask under the BadArrayNewLength threshold. Bool
        # is a subclass spelling and is refused by the same check.
        raise ValueError(
            "bucket count %r is not an integer qword" % (new_count,))
    new_count &= MASK64
    # Validate the table record and collect the old list before
    # allocating or detaching anything: a malformed record is
    # refused with the table and chain untouched, and the
    # allocation-failure restore below only ever writes the
    # snapshot into a validated table.
    nodes = _validate_table(table)
    if new_count == 1:
        new_buckets = [None]
        embedded_new = True
    else:
        try:
            new_buckets = _allocate_buckets(new_count)
        except (BadAlloc, BadArrayNewLength, MemoryError):
            # At 0x5f0e63c R12 still points to the caller's saved qword.
            if saved_field_0x28 is not _NO_SNAPSHOT:
                table.field_0x28 = saved_field_0x28
            raise
        embedded_new = False

    # The list was collected and validated above, before the
    # detach: valid lists detach and reinsert exactly as before,
    # including the count-0 div fault after the detach.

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

    freed = not table.embedded
    table.buckets = new_buckets
    table.bucket_count = new_count
    table.embedded = embedded_new
    return {"freed_old_array": freed, "bucket_count": new_count,
            "embedded": embedded_new}
