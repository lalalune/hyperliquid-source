"""Python model of node #115's key-to-value lookup pair:
the key lookup routine at 0x5d8cf70 and the second-stage value
lookup at 0x5d8ce90, which the key lookup tail-jumps into on a
match (site 0x5d8cfea).

RE-001 work item: research/work-items/RE-001-key-value-lookup-115/.

Key lookup, stated literally. It takes a map object in rdi and a
key in rsi, where the key is a (pointer, length) pair: the key
bytes live at [key+0x00] and the length is the qword at
[key+0x08]. The map's qword at +0x18 decides the path: when it
is greater than 20 (unsigned) the hash path runs, otherwise the
small path runs.

Small path: the node chain starts at the qword at map+0x10.
Each node carries its successor at +0x00, its key bytes at
+0x08 and its key length at +0x10. Nodes are scanned in chain
order; a node matches when its length equals the key length and
either the length is zero (no memcmp is issued for an empty
key) or memcmp over exactly that many bytes reports equal. On
a match the dword at the node +0x28 is the id handed to the
value lookup; on exhaustion (a null head or a null successor)
the lookup returns 0 at once.

Hash path: the key bytes and length are passed to the _Hash_bytes
library call with seed 0xc70f6907 (a PLT call, not node logic;
the model takes its result as an input). The bucket count is
the qword at map+0x08 and the bucket array is the qword at
map+0x00; the bucket index is hash % bucket_count. A zero slot
means a miss. Otherwise the slot points at a header whose +0x00
field is the first node; each node carries its successor at
+0x00, its key bytes at +0x08, its key length at +0x10, its id
at +0x28 (dword) and its stored hash at +0x30. A node matches
when its stored hash equals the computed hash, its length
equals the key length, and either the length is zero or memcmp
over exactly that many bytes reports equal. Advancing past a
node stops with a miss when the successor is null or when the
successor's stored hash % bucket_count differs from the bucket
index (the bucket's nodes form one contiguous chain segment).
On a match the node's +0x28 dword is handed to the value
lookup.

Value lookup, stated literally. It takes the same map object in
rdi (the tail jump passes rdi unchanged) and the id in esi
(the dword is zero-extended). The qword at map+0x50 decides
the path.

Small path (flag zero): the value chain starts at the qword at
map+0x48. Each value node carries its successor at +0x00, its
id dword at +0x08 and its value pointer at +0x10. The first
node whose id equals the sought id yields its +0x10 value; a
null head or chain exhaustion returns 0. A matched node whose
+0x10 value is itself 0 therefore returns 0, exactly like a
miss.

Bucketed path (flag nonzero): the bucket count is the qword at
map+0x40 and the bucket array is the qword at map+0x38; the
bucket index is id % bucket_count. A zero slot means a miss.
Otherwise the slot points at a header whose +0x00 field is the
first value node, and nodes are scanned the same way as the
key hash path: advancing past a node stops with a miss when
the successor is null or when the successor's id %
bucket_count differs from the bucket index. On a match the
value is the matched node's +0x10 field, reached through its
predecessor's +0x00 field (for the first node, through the
header); if that predecessor field were null the binary would
return 0, which the model mirrors only for a null header slot
(the first node itself is dereferenced unchecked, see below).

Representation: maps, nodes and value nodes are dicts. A map
has keys "count" (+0x18), "small_head" (+0x10), "bucket_count"
(+0x08), "buckets" (+0x00, a list of headers or None),
"value_flag" (+0x50), "value_head" (+0x48),
"value_bucket_count" (+0x40) and "value_buckets" (+0x38, a list
of headers or None). A key node has "next", "key" (bytes),
"id" (dword int) and "hash" (stored hash int); a bucket header
has only "next". A value node has "next", "id" and "value"
(int, 0 for a null pointer). A missing map field raises
ValueError; the binary would simply read whatever bytes lie at
that address, so a missing field is a modelling gap, not a
binary behavior. Two inputs the binary dereferences without a
null check also raise in the model instead of faulting: a
bucket header whose +0x00 field is null, and a bucket count of
zero (a division by zero). The _Hash_bytes result and memcmp
are library behavior, not reconstructed here: the model takes
the hash as an argument and compares key bytes directly.

NOT claimed: what the map, its nodes, the keys or the ids
denote; the _Hash_bytes algorithm itself; any caller semantics
beyond the census (the nine key-lookup call sites and the
eight value-lookup call sites are recorded by address in the
packet's callers.tsv only); or the wrapper at 0x5d8cf30, which
calls the value lookup and stores its result but is not
modelled here.
"""

from decimal import Decimal
from fractions import Fraction

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
SMALL_LIMIT = 20
HASH_SEED = 0xC70F6907


def _require(mapping, field):
    # Field names are exact str keys: a str-subclass key is
    # hash-equal to the field name, so a plain lookup aliases a
    # record the model never spelled (same exactness the dict
    # container itself already requires in _exact_dict). A
    # subclass-keyed field reads as missing, like an absent one.
    for key in mapping:
        if type(key) is str and key == field:
            return mapping[key]
    raise ValueError("missing field %r" % field)


def _null_or(value):
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque pointer token: False, 0.0 and
    # Decimal(0) hash/compare as the null qword yet read as a
    # live pointer (cf. sibling_driver_115._is_null_qword and
    # two_flag_lazy_init_115._is_null_ptr). Refuse them.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("pointer qword is not an exact integer: %r"
                         % (value,))
    # Chain heads, successors and bucket slots are tested as whole
    # qwords (test %rbx,%rbx at 0x5d8cf93/0x5d8cfb3, test %r15,%r15
    # at 0x5d8d031, test %rsi,%rsi at 0x5d8d043, test %rcx,%rcx at
    # 0x5d8ce9f/0x5d8cede, test %r8,%r8 at 0x5d8cef0), so an exact
    # int wrapping to zero is the same null pointer as None.
    if type(value) is int and value & MASK64 == 0:
        return None
    return value


def _pointer(mapping, field):
    """Read a pointer field; a zero qword is null, like None."""
    return _null_or(_require(mapping, field))


def _exact_dict(value, name):
    # Maps, nodes, headers and value nodes are plain dicts: a dict
    # subclass can spell fields through its own __getitem__, and a
    # non-dict crashes the field reads with a raw TypeError instead
    # of the model's ValueError for a modelling gap.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict, got %s"
                         % (name, type(value).__name__))
    return value


def _exact_buckets(value, name):
    # The bucket array is a list of headers or None: a dict would
    # alias slots by key, a str would read characters as headers,
    # and a list subclass can spell a header per read.
    if type(value) not in (list, tuple):
        raise ValueError("%s must be an exact list/tuple, got %s"
                         % (name, type(value).__name__))
    return value


def _key_bytes(value, name):
    # Keys are byte strings compared by memcmp over exactly the
    # key length, read as the raw underlying bytes: bytes() on
    # a bytes subclass substitutes whatever its __bytes__
    # returns, so a subclass key b"ZZ" matched node key b"AB"
    # and fabricated a hit; a str/list spelling would otherwise
    # silently miss (or match by element values).
    if type(value) is memoryview:
        if value.ndim != 1 or not value.c_contiguous:
            # tobytes() would compact a strided view or flatten a
            # multi-dimensional one, fabricating a memcmp hit on
            # a key the caller never supplied.
            raise ValueError("%s must be bytes-like, got %s"
                             % (name, type(value).__name__))
        return value.tobytes()
    if isinstance(value, bytearray):
        # Read the underlying storage through the base class:
        # the buffer protocol does not read a subclass's
        # storage, because __buffer__ can spell a key the
        # subclass never held (storage b"ZZ" presenting b"AB"
        # fabricated a hit), and bytes()/slicing dispatch to
        # subclass __bytes__/__getitem__ overrides.
        return bytes(bytearray.__getitem__(value, slice(None)))
    if isinstance(value, bytes):
        return bytes.__getitem__(value, slice(None))
    raise ValueError("%s must be bytes-like, got %s"
                     % (name, type(value).__name__))


def _exact(value, name):
    """Require an exact int field value; reject bool/float aliasing.

    bool is an int subclass, so True/False would otherwise read as
    1/0, and a float fails later with a TypeError from the bit ops.
    Both are rejected up front with ValueError. Out-of-range ints
    still wrap at native width (see the callers).
    """
    if type(value) is not int:
        raise ValueError("%s must be an exact int, got %s"
                         % (name, type(value).__name__))
    return value


def _bucket_index(hash_value, bucket_count):
    # Both operands are qwords in the binary (div %rbp at
    # 0x5d8d023, div %r9 at 0x5d8ced0), so they are read at
    # 64-bit width before the division.
    hash_value = _exact(hash_value, "hash_value")
    bucket_count = _exact(bucket_count, "bucket_count")
    bucket_count &= MASK64
    if bucket_count == 0:
        raise ValueError("bucket count is zero (binary would fault)")
    return (hash_value & MASK64) % bucket_count


def _advance_hash_node(node, bucket_index, bucket_count):
    """Return the next key node, or None on a binary miss stop.

    The binary stops with a miss when the successor is null or
    when the successor's stored hash % bucket_count differs from
    the bucket index.
    """
    nxt = _pointer(node, "next")
    if nxt is None:
        return None
    _exact_dict(nxt, "key node")
    if _bucket_index(_require(nxt, "hash"), bucket_count) != bucket_index:
        return None
    return nxt


def lookup_id(map_obj, key, hash_value):
    """Run the 0x5d8cf70 key lookup; return the id dword or None.

    Returns None exactly where the binary returns 0 without
    reaching the value lookup (a miss). On a match returns the
    matched node's +0x28 dword.
    """
    _exact_dict(map_obj, "map")
    # The count is the qword at map+0x18, compared unsigned
    # against 20 (cmpq $0x14,0x18(%rdi); ja at 0x5d8cf88), so
    # it is read at 64-bit width: -1 takes the hash path and
    # 2**64 + 3 reads back as 3.
    count = _exact(_require(map_obj, "count"), "count") & MASK64
    # The computed hash is the qword _Hash_bytes returns in rax.
    hash_value = _exact(hash_value, "hash_value") & MASK64
    # The sought key is read only where a node key is compared:
    # an empty chain or empty bucket slot returns without it.
    key_bytes = None
    if count > SMALL_LIMIT:
        bucket_count = _require(map_obj, "bucket_count")
        buckets = _exact_buckets(_require(map_obj, "buckets"), "buckets")
        bucket_index = _bucket_index(hash_value, bucket_count)
        if bucket_index >= len(buckets):
            raise ValueError("bucket index out of range")
        header = _null_or(buckets[bucket_index])
        if header is None:
            return None
        _exact_dict(header, "bucket header")
        node = _pointer(header, "next")
        if node is None:
            raise ValueError("bucket header with a null first node")
        seen = set()
        while True:
            _exact_dict(node, "key node")
            # A cyclic bucket segment never reaches a null or
            # foreign-bucket successor; fail fast instead of
            # looping forever on a malformed chain.
            if id(node) in seen:
                raise ValueError("cyclic key chain")
            seen.add(id(node))
            # The stored hash is the qword at node+0x30
            # (mov 0x30(%rbx),%rcx; cmp %rcx,%r14 at 0x5d8d05f).
            if _exact(_require(node, "hash"), "hash") & MASK64 == hash_value:
                if key_bytes is None:
                    key_bytes = _key_bytes(key, "key")
                node_key = _key_bytes(_require(node, "key"), "node key")
                if len(node_key) == len(key_bytes):
                    if len(key_bytes) == 0 or node_key == key_bytes:
                        return _exact(_require(node, "id"), "id") & MASK32
            node = _advance_hash_node(node, bucket_index, bucket_count)
            if node is None:
                return None
    head = _pointer(map_obj, "small_head")
    node = head
    seen = set()
    while node is not None:
        _exact_dict(node, "key node")
        if id(node) in seen:
            raise ValueError("cyclic key chain")
        seen.add(id(node))
        if key_bytes is None:
            key_bytes = _key_bytes(key, "key")
        node_key = _key_bytes(_require(node, "key"), "node key")
        if len(node_key) == len(key_bytes):
            if len(key_bytes) == 0 or node_key == key_bytes:
                return _exact(_require(node, "id"), "id") & MASK32
        node = _pointer(node, "next")
    return None


def value_lookup(map_obj, wanted_id):
    """Run the 0x5d8ce90 value lookup; return the value or 0."""
    wanted_id = _exact(wanted_id, "wanted_id") & MASK32
    _exact_dict(map_obj, "map")
    # The flag is the qword at map+0x50 (cmpq $0x0,0x50(%rdi)
    # at 0x5d8ce94), so 2**64 reads back as zero.
    flag = _exact(_require(map_obj, "value_flag"), "value_flag") & MASK64
    if flag == 0:
        node = _pointer(map_obj, "value_head")
        seen = set()
        while node is not None:
            _exact_dict(node, "value node")
            if id(node) in seen:
                raise ValueError("cyclic value chain")
            seen.add(id(node))
            if _exact(_require(node, "id"), "id") & MASK32 == wanted_id:
                # The value is the qword at node+0x10
                # (mov 0x10(%rcx),%rcx at 0x5d8cebd).
                return _exact(_require(node, "value"), "value") & MASK64
            node = _pointer(node, "next")
        return 0
    bucket_count = _require(map_obj, "value_bucket_count")
    buckets = _exact_buckets(_require(map_obj, "value_buckets"),
                             "value_buckets")
    bucket_index = _bucket_index(wanted_id, bucket_count)
    if bucket_index >= len(buckets):
        raise ValueError("bucket index out of range")
    header = _null_or(buckets[bucket_index])
    if header is None:
        return 0
    _exact_dict(header, "bucket header")
    prev = header
    node = _pointer(header, "next")
    if node is None:
        raise ValueError("bucket header with a null first node")
    seen = set()
    while True:
        _exact_dict(node, "value node")
        if id(node) in seen:
            raise ValueError("cyclic value chain")
        seen.add(id(node))
        if _exact(_require(node, "id"), "id") & MASK32 == wanted_id:
            # The binary reaches the value through the
            # predecessor's +0x00 field; that field is this
            # node by construction, so its +0x10 is the value.
            if _pointer(prev, "next") is None:
                return 0
            return _exact(_require(node, "value"), "value") & MASK64
        nxt = _pointer(node, "next")
        if nxt is None:
            return 0
        _exact_dict(nxt, "value node")
        # The successor id is loaded as a dword and
        # zero-extended before the division (mov 0x8(%r8),%edi
        # at 0x5d8cef5; div %r9 at 0x5d8cf00).
        if _bucket_index(_exact(_require(nxt, "id"), "id") & MASK32, bucket_count) != bucket_index:
            return 0
        prev, node = node, nxt


def lookup(map_obj, key, hash_value):
    """Run the whole pair end to end: key -> id -> value, or 0."""
    found = lookup_id(map_obj, key, hash_value)
    if found is None:
        return 0
    return value_lookup(map_obj, found)
