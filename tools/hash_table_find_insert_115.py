"""Python model of node #115 hash-table find-or-insert (0x5f0e660).

RE-001 work item. The model follows the window's observed behavior,
not a C++ spelling: the exact standard-library name of the container
is inference, the mechanics below are the window's.

Observed layout
---------------
Container (``this``):
  +0x00  bucket array (slots hold a before-node, or the address of
         the +0x10 head field for a bucket whose first node is the
         list head, or null for a never-touched bucket)
  +0x08  bucket count
  +0x10  list-head field (the before-begin node)
  +0x18  element count (incremented only on insert, never on a hit)
  +0x20  rehash-policy object (passed to _M_need_rehash)
  +0x28  field whose value is copied to a stack slot before
         _M_need_rehash and whose address is passed to the rehash
         callee (0x5f0e520, mapped by the neighbouring RE-001 packet);
         the callee's landing pad writes the saved value back to
         this+0x28, so the argument reads as a restore pointer.

Node:
  +0x00  next node (or null)
  +0x08  key pointer (the key bytes in this model)
  +0x10  key length
  +0x18  mapped-value slot; the function returns its address
  +0x20  hash code (compared as a full 64-bit word against the
         zero-extended 32-bit hash from the hash call)

Behavior (one function, end to end)
-----------------------------------
1. Hash the key: the window calls 0x61c34a0 with (key pointer,
   key length, 0x18d). The hash body is cited by contract here (as
   in the neighbouring packets); the model takes the resulting
   32-bit hash as an input, so the table mechanics are testable
   without re-proving the hash.
2. Bucket = hash % bucket_count (a 64-bit division with no zero
   guard in-window; a zero bucket count faults, mirrored here by
   Python's ZeroDivisionError).
3. Walk the bucket's run: from the slot's before-node, each
   candidate must match the full hash code, then the key length,
   then the key bytes (memcmp). Advancing moves to the next node;
   the walk ends (insert path) when the next node is null or
   belongs to a different bucket.
4. Hit: return the node's mapped-value slot (the node object here).
5. Miss: allocate a 0x28-byte node, copy the 16-byte key record,
   zero the mapped-value slot, ask _M_need_rehash(bucket_count,
   element_count, 1); when it reports a new count, call the rehash
   callee with (new_count, saved this+0x28) and recompute the
   bucket under the new count. Then splice the node in:
   - empty slot: the node becomes the list head; the old head's
     bucket slot (when the old head exists) is rewritten to the
     new node first, then this bucket's slot is set to the head
     field address (so a same-bucket old head ends up pointing at
     the head field, not at the new node);
   - occupied slot: the slot value is re-read at insert time and
     the node is spliced directly after that before-node (or after
     the head field when the slot holds the head address) -- even
     when the walk ended at a foreign-bucket node or at null, the
     splice position comes from the slot, not from the walk.
   The element count increments and the new node's mapped-value
   slot address is returned.
6. Cleanup: a throw from _M_need_rehash or the rehash callee runs
   the landing pad at 0x5f0e84e, which deletes the new node with
   the sized operator delete (0x28 bytes) and resumes unwinding.
   Python propagates the failure without linking the pending node.
   The rehash callee restores the saved field on allocation failure.
   Native deallocation and the policy implementation are outside
   this model.
"""

if __package__:
    from .hash_table_rehash_115 import (
        HEAD, Node as _RehashNode, Table as _Table, _NO_SNAPSHOT,
        rehash as _rehash_exact)
else:
    from hash_table_rehash_115 import (
        HEAD, Node as _RehashNode, Table as _Table, _NO_SNAPSHOT,
        rehash as _rehash_exact)


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # 0x5f0e660: test %reg,%reg on bucket slot, list head (+0x10), and node+0x00 treats 64-bit zero pointers as null.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _qword(name, value):
    # Exact int only, as in the rehash sibling: an int subclass
    # masks through its own __and__, so its face value is not the
    # qword the window divides/compares (a hash spelling 1 would
    # bucket and compare as 1 whatever its face value).
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _node(value):
    # Chain entries are the modelled nodes: a foreign object
    # spelling key/hash_code/next would be walked (and returned
    # on a "hit") as a node nobody inserted, and one missing an
    # attribute crashes the walk raw.
    if type(value) is not Node:
        raise ValueError("table chain holds a non-modelled node")
    return value


class Node(object):
    """One hash-table node (offsets +0x00/+0x08/+0x10/+0x18/+0x20)."""

    def __init__(self, key, hash_code):
        # The key record is a byte string (+0x08/+0x10): a str or
        # list key never equals the bytes a later lookup presents,
        # and a bytearray key aliases the caller's buffer, so
        # mutating it after insert renames the node in place and
        # the original key inserts a duplicate.
        if type(key) is not bytes:
            raise ValueError("key must be exact bytes")
        self.key = key            # bytes; +0x08 pointer, +0x10 length
        self.hash_code = hash_code  # +0x20
        self.value = 0            # +0x18 mapped-value slot
        self.next = None          # +0x00

    def __repr__(self):
        return "Node(%r, hash=%r)" % (self.key, self.hash_code)


class Table(_Table):
    """Container fields +0x00/+0x08/+0x10/+0x18 (+0x28 saved field)."""

    def __init__(self, bucket_count, field_0x28=None):
        bucket_count = _qword("bucket_count", bucket_count)
        super().__init__([None] * bucket_count, bucket_count, None,
                         field_0x28=field_0x28)
        self.size = 0  # +0x18

    def nodes_in_order(self):
        out = []
        seen = set()
        cur = self.head
        while not _is_null_qword(cur):
            _node(cur)
            if id(cur) in seen:
                raise ValueError("node list does not terminate")
            seen.add(id(cur))
            out.append(cur)
            cur = cur.next
        return out


def _reference_rehash(table, new_count, saved_field_0x28=_NO_SNAPSHOT):
    """Run the sibling rehash callee on this module's table.

    The callee refuses anything but its own exact ``Table`` (a
    subclass could spell the embedded flag/head through
    properties), while this module's ``Table`` is a subclass of
    it carrying the element count -- so handing the table over
    directly made every default-rehash insert refuse with
    ``ValueError`` instead of rebuilding. Bridge through an
    exact-table/exact-node proxies sharing the modelled
    fields, then copy the installed state back. On a throw, the two fields the
    callee can have touched before raising -- the head it
    detaches before the count-0 division fault and the +0x28
    field its landing pad restores on allocation failure --
    are copied back before the exception propagates; the
    bucket array/count/embedded flag are only installed on
    success, so they stay as they were.
    """
    if type(table) is not Table:
        return _rehash_exact(table, new_count, saved_field_0x28)
    # The callee likewise refuses anything but its own exact Node,
    # and this module's Node is a distinct class carrying the key
    # record, so handing the chain over directly made every
    # default-rehash insert on a non-empty table refuse with
    # ValueError. Bridge the chain through exact-node proxies
    # (hash/next only, the fields the callee reads) and map the
    # installed head/buckets/next links back to the original
    # nodes, preserving node identity for later lookups.
    originals = []
    seen = set()
    cur = table.head
    while not _is_null_qword(cur):
        _node(cur)
        if id(cur) in seen:
            raise ValueError("node list does not terminate")
        seen.add(id(cur))
        originals.append(cur)
        cur = cur.next
    proxies = {}
    for node in originals:
        proxies[id(node)] = _RehashNode(_qword("node hash_code",
                                               node.hash_code))
    for node in originals:
        proxies[id(node)].next = (proxies[id(node.next)]
                                  if not _is_null_qword(node.next) else None)
    back = {id(proxy): node for node, proxy in
            ((node, proxies[id(node)]) for node in originals)}

    def unproxy(value):
        return back.get(id(value), value)

    proxy = _Table([proxies.get(id(slot), slot)
                    for slot in table.buckets],
                   table.bucket_count,
                   proxies[id(table.head)]
                   if not _is_null_qword(table.head) else None,
                   embedded=table.embedded,
                   field_0x28=table.field_0x28)
    try:
        result = _rehash_exact(proxy, new_count, saved_field_0x28)
    except BaseException:
        for node in originals:
            node.next = unproxy(proxies[id(node)].next)
        table.head = unproxy(proxy.head)
        table.field_0x28 = proxy.field_0x28
        raise
    for node in originals:
        node.hash_code = proxies[id(node)].hash_code
        node.next = unproxy(proxies[id(node)].next)
    table.buckets = [unproxy(slot) for slot in proxy.buckets]
    table.bucket_count = proxy.bucket_count
    table.head = unproxy(proxy.head)
    table.embedded = proxy.embedded
    table.field_0x28 = proxy.field_0x28
    return result


def _deref(marker, head):
    """What a slot's before-node points at: the bucket's first node."""
    if marker is HEAD:
        return head
    return marker.next


def _set_next(marker, table, node):
    """Store ``node`` as the successor of a slot's before-node."""
    if marker is HEAD:
        table.head = node
    else:
        marker.next = node


def find_or_insert(table, key, hash_code, need_rehash, rehash=None):
    """Find ``key`` or insert it; return ``(node, was_inserted)``.

    ``need_rehash(bucket_count, element_count, 1)`` must return
    ``(needed, new_count)`` like _M_need_rehash. ``rehash`` defaults
    to :func:`_reference_rehash` and is called as
    ``rehash(table, new_count, saved_field_0x28)``.
    """
    if rehash is None:
        rehash = _reference_rehash
    # Refuse a non-bytes key before the walk: it can never hit a
    # bytes node (length/memcmp compare byte strings), so it
    # would insert a second node for the same logical key, and a
    # bytearray would alias the caller's mutable buffer.
    if type(key) is not bytes:
        raise ValueError("key must be exact bytes")
    # The hash code is compared and divided as a full qword.
    hash_code = _qword("hash_code", hash_code)
    # The container is the modelled table with its bucket list:
    # a foreign object crashes on the attribute reads raw, and a
    # dict/tuple buckets value would spell slots by key/position.
    if type(table) is not Table:
        raise ValueError("table is not an exact modelled table")
    if type(table.buckets) is not list:
        raise ValueError("buckets must be an exact list")
    count = len(table.buckets)
    bucket = hash_code % count  # no zero guard in-window
    marker = table.buckets[bucket]
    if not _is_null_qword(marker):
        if marker is not HEAD:
            _node(marker)
        cur = _deref(marker, table.head)
        while True:
            if _is_null_qword(cur):
                break
            _node(cur)
            if _qword("node hash_code", cur.hash_code) != hash_code:
                pass  # advance below
            elif type(cur.key) is not bytes:
                # The key record is exact bytes (Node.__init__
                # refuses anything else); a mutated str/list key
                # can never memcmp-hit and would insert a second
                # node for the same logical key.
                raise ValueError("node key must be exact bytes")
            elif len(cur.key) != len(key) or cur.key != key:
                pass  # advance below (length check, then memcmp)
            else:
                return cur, False
            nxt = cur.next
            if _is_null_qword(nxt):
                break
            _node(nxt)
            if _qword("node hash_code", nxt.hash_code) % count != bucket:
                break  # the bucket's run has ended
            cur = nxt
    # Miss: allocate the node, copy the key record, zero the value.
    # NOTE: the splice below re-reads the slot value (as the window
    # does at 0x5f0e7af); it does NOT splice after the last walked
    # node. A run that ends at a foreign-bucket node still inserts
    # directly after the bucket's before-node.
    # Element count (+0x18) is read only on the miss path; validate
    # it before the policy call so a refusal leaves the table alone.
    size = _qword("element_count", table.size)
    node = Node(key, hash_code)
    saved = table.field_0x28  # copied to a stack slot before the call
    if not callable(need_rehash):
        raise ValueError("need_rehash is not callable")
    policy = need_rehash(len(table.buckets), size, 1)
    # The policy returns the (needed, new_count) pair: unpacking
    # alone reads a dict as its keys and a str as its characters,
    # and a truthy non-bool "needed" would run the rehash for a
    # spelling that names no rehash.
    if type(policy) is not tuple or len(policy) != 2:
        raise ValueError("need_rehash must return an exact pair")
    needed, new_count = policy
    if type(needed) is not bool:
        raise ValueError("need_rehash needed flag must be a bool")
    if needed:
        _qword("new_count", new_count)
        if not callable(rehash):
            raise ValueError("rehash is not callable")
        rehash(table, new_count, saved)
        if type(table.buckets) is not list:
            raise ValueError("buckets must be an exact list")
        bucket = hash_code % len(table.buckets)  # recomputed, as in-window
    elif type(table.buckets) is not list:
        raise ValueError("buckets must be an exact list")
    # 0x5f0e7a0..0x5f0e7af: reload table.buckets and table.buckets[bucket]
    # after _M_need_rehash returns even on the non-rehash path.
    marker = table.buckets[bucket]
    if not _is_null_qword(marker) and marker is not HEAD:
        _node(marker)
    # 0x5f0e7c5: addq $0x1,0x18(%r12) increments the current element count
    # after _M_need_rehash / rehash rather than the pre-policy snapshot.
    post_size = _qword("element_count", table.size)
    # The policy/rehash callbacks ran after the miss walk: a
    # callback that inserted this same key (reentrant
    # find_or_insert) left a node the splice below duplicated,
    # so the table held two nodes for one key and size counted
    # both. Re-walk the (possibly rebuilt) bucket run and
    # return the callback's node instead of splicing a second.
    if not _is_null_qword(marker):
        cur = _deref(marker, table.head)
        seen_ids = set()
        while not _is_null_qword(cur) and id(cur) not in seen_ids:
            seen_ids.add(id(cur)); _node(cur)
            if (_qword("node hash_code", cur.hash_code) == hash_code
                    and type(cur.key) is bytes and cur.key == key):
                return cur, False
            nxt = cur.next
            if _is_null_qword(nxt):
                break
            _node(nxt)
            if _qword("node hash_code", nxt.hash_code) % len(table.buckets) != bucket:
                break
            cur = nxt
    if marker is None:
        old_head = table.head
        if not _is_null_qword(old_head):
            _node(old_head)
        else:
            old_head = None
        table.head = node
        node.next = old_head
        if old_head is not None:
            # Old head's bucket slot first, then this slot: a
            # same-bucket old head ends up pointing at the head
            # field, not at the new node.
            table.buckets[_qword("node hash_code", old_head.hash_code)
                          % len(table.buckets)] = node
        table.buckets[bucket] = HEAD
    else:
        node.next = _deref(marker, table.head)
        _set_next(marker, table, node)
    table.size = (post_size + 1) & MASK64
    return node, True
