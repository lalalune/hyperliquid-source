"""Model of node #115 unmatched-node minimum scan 0x5f134b0, its
value callee 0x5f0a1d0 and its null-query caller 0x5d8bd30.

The window walks the intrusive list hanging off its argument
object (sentinel at object + 0x08, node next at + 0x00, node
key-record pointer at + 0x10). For each node it asks whether the
node's key record is matched by the query record (second argument):
with a null query every node is unmatched; in linear mode the
query's chain (head at query + 0x10, entry next at + 0x00, entry
key at + 0x08) must contain the node's key record; in hash mode
(query + 0x18 nonzero) the node's key is divided by the bucket
count at query + 0x08 and the bucket chain must contain it, with
every later chain entry's key required to hash to the same bucket.
For every unmatched node the window calls 0x5f0a1d0, which returns
the qword at key-record + 0xc38, and keeps the minimum over the
nonzero results (a zero result is skipped, so the result is 0 when
no unmatched node yields a nonzero value). Matched nodes contribute
nothing. An empty outer list returns 0.

Key records in the model carry an integer key_id standing in for
the pointer value the window divides in hash mode; linear matching
uses object identity, as the window compares pointers.
"""


def _getattr_strict(value, name, *args):
    """getattr(value, name[, default]) refusing an empty computed name.

    A computed attribute name that silently collapsed to "" never
    identifies a real attribute: getattr(obj, "", default) returns
    the default, indistinguishable from a legitimately missing
    attribute, so a stripped field name or empty marker is masked
    as "absent" and surfaces far downstream. Reject an empty str
    name; every other call delegates unchanged, including the
    optional default.
    """
    if isinstance(name, str) and not name:
        raise ValueError("getattr name is empty; refusing silent default on %r" % (value,))
    return getattr(value, name, *args)


MASK = (1 << 64) - 1


def _is_null_qword(value):
    # 0x5f134dc / 0x5f13503 / 0x5f1353c / 0x5f13550: test %reg,%reg; je.
    return value is None or (type(value) is int and (value & MASK) == 0)


def _qword(value, label):
    # Exact int only: an int subclass masks through its own
    # __and__, so its face value is not the qword in the object,
    # and a float/str spelling would fault raw in the mask.
    if type(value) is not int:
        raise ValueError("%s must be an integer qword" % label)
    return value & MASK


def _need(obj, cls, label):
    # Exact modelled objects only: a subclass can spell
    # value_c38/key_id/head/nxt/key through properties that
    # answer differently at the match read and the value
    # read, so the scan would keep a minimum (or a match)
    # the stored fields never held.
    if type(obj) is not cls:
        raise ValueError("%s must be an exact %s" % (label, cls.__name__))
    return obj


_MISSING = object()


def _attr(record, name, label):
    # A modelled record whose slot was deleted after construction
    # crashes the scan with a raw AttributeError mid-walk; refuse
    # it like the foreign/subclass spellings above.
    value = _getattr_strict(record, name, _MISSING)
    if value is _MISSING:
        raise ValueError("%s is missing slot %r" % (label, name))
    return value


def _exact_list(value, label):
    # Exact list only: a dict spells entries by key, a tuple or a
    # list subclass can lie about the modelled array's contents.
    if type(value) is not list:
        raise ValueError("%s must be a list" % label)
    return value


class KeyRecord:
    """One outer-list node's key record (the pointer at node + 0x10).

    value_c38 is the qword the value callee reads at + 0xc38;
    key_id stands in for the record's address in hash-mode division.
    """

    def __init__(self, value_c38, key_id=0):
        # Both are native qwords: value_c38 is loaded with
        # `mov 0xc38(%rdi),%rax` and key_id stands in for the
        # 64-bit pointer the hash mode divides, so neither can
        # carry bits above bit 63.
        self.value_c38 = _qword(value_c38, "value_c38")
        self.key_id = _qword(key_id, "key_id")


class ChainEntry:
    """A query chain entry: key record pointer, then next at + 0x00."""

    def __init__(self, key, nxt=None):
        self.key = key
        self.nxt = nxt


class HashBucket:
    """One hash-bucket array slot: None means the slot itself is
    null (no match); a bucket whose head is None would fault in the
    window when it reads the head's key field."""

    def __init__(self, head=None):
        self.head = head


class LinearQuery:
    def __init__(self, head=None):
        self.head = head


class HashQuery:
    def __init__(self, divisor, buckets):
        # The bucket count is `mov 0x8(%rbp),%r8` feeding the
        # 64-bit `div %r8`, so it is a native qword too: 2**64
        # reads back as 0 and faults like any zero divisor.
        self.divisor = _qword(divisor, "divisor")
        self.buckets = _exact_list(buckets, "buckets")


def value_of(key_record):
    """The 0x5f0a1d0 value callee: the qword at key-record + 0xc38."""
    _need(key_record, KeyRecord, "key record")
    # Re-read at native width so post-construction mutation
    # cannot alias a float or int-subclass spelling.
    return _qword(_attr(key_record, "value_c38", "key record"), "value_c38")


def match_linear(node, query):
    """Linear mode (query + 0x18 == 0): True iff some chain entry's
    + 0x08 field equals the node's key record."""
    _need(query, LinearQuery, "linear query")
    entry = _attr(query, "head", "linear query")
    while not _is_null_qword(entry):
        _need(entry, ChainEntry, "chain entry")
        if _attr(entry, "key", "chain entry") is node:
            return True
        entry = _attr(entry, "nxt", "chain entry")
    return False


def match_hash(node, query):
    """Hash mode (query + 0x18 != 0), following the window literally.

    The bucket index is the node's key divided by the bucket count
    (unsigned div; a zero divisor faults, modelled as raising).
    A null bucket slot means no match. The first entry's key is
    compared directly; every later entry's key must hash to the
    same bucket or the search ends as no match. On a hit the window
    tests the link that led to the entry ((%r9)); that link is the
    matching entry itself by construction, so a hit always counts
    here, and the zero arm is recorded as an open unknown.
    """
    # Re-read the divisor, key, and bucket array at their native
    # shapes so post-construction mutation cannot alias them.
    _need(query, HashQuery, "hash query")
    divisor = _qword(_attr(query, "divisor", "hash query"), "divisor")
    if divisor == 0:
        raise ValueError(
            "hash mode with bucket count 0 faults on div (no guard)")
    bucket = _qword(_attr(node, "key_id", "node"), "key_id") % divisor
    buckets = _exact_list(_attr(query, "buckets", "hash query"), "buckets")
    if bucket >= len(buckets):
        raise ValueError("bucket index outside the modelled array")
    slot = buckets[bucket]
    if _is_null_qword(slot):
        return False
    _need(slot, HashBucket, "bucket")
    cur = _attr(slot, "head", "bucket")
    if _is_null_qword(cur):
        raise ValueError(
            "bucket wrapper with null head would fault reading its key")
    _need(cur, ChainEntry, "chain entry")
    if _attr(cur, "key", "chain entry") is node:
        return not _is_null_qword(_attr(slot, "head", "bucket"))
    while True:
        nxt = _attr(cur, "nxt", "chain entry")
        if _is_null_qword(nxt):
            return False
        _need(nxt, ChainEntry, "chain entry")
        nxt_key = _need(_attr(nxt, "key", "chain entry"), KeyRecord, "chain entry key")
        if _qword(_attr(nxt_key, "key_id", "chain entry key"), "key_id") % divisor != bucket:
            return False
        prev = cur
        cur = nxt
        if _attr(cur, "key", "chain entry") is node:
            return _attr(prev, "nxt", "chain entry") is not None


def scan(nodes, query):
    """The 0x5f134b0 scan: minimum nonzero 0xc38 value over the
    unmatched nodes, or 0 when there is none (including an empty
    outer list and a null query counting every node)."""
    _exact_list(nodes, "nodes")
    best = 0
    for node in nodes:
        _need(node, KeyRecord, "node")
        if _is_null_qword(query):
            matched = False
        elif type(query) is LinearQuery:
            matched = match_linear(node, query)
        elif type(query) is HashQuery:
            matched = match_hash(node, query)
        else:
            raise ValueError("unknown query shape")
        if matched:
            continue
        result = value_of(node)
        if result != 0 and (best == 0 or result < best):
            best = result
    return best


def caller_min(flag_nonzero, field948, scan_nodes, record8e8_value):
    """The 0x5d8bd30 caller, modelled whole from its own window.

    When the byte at object + 0x978 is zero it returns the field at
    object + 0x948 at once. Otherwise it scans the list at
    object + 0x8f0 with a null query, takes the scan result when it
    is nonzero and below field948, and then takes the smaller of
    that candidate and the + 0xc38 value of the record at
    object + 0x8e8, with a zero value leaving the candidate in
    place instead of forcing zero.
    """
    # field948 (`mov 0x948(%rdi),%rbp`) is a native 64-bit load and
    # is returned at once on the zero-flag arm, so it is masked here.
    # The +0x8e8 record value (the same qword callee) is only read
    # after the scan on the nonzero arm; masking it eagerly crashed
    # the zero-flag arm on a placeholder for a field the caller
    # never reads there.
    field948 = _qword(field948, "field948")
    # The flag is one byte (`cmpb $0x0,0x978(%rdi)` at 0x5d8bd38),
    # so only its low 8 bits decide the arm: 256 reads back as the
    # zero byte and returns field948 without scanning. An exact
    # int (or the bool spelling of the byte) only: a float/str or
    # int-subclass spelling is not the byte in the object.
    if type(flag_nonzero) is bool:
        flag_nonzero = int(flag_nonzero)
    if type(flag_nonzero) is not int:
        raise ValueError("flag must be an integer byte")
    if not flag_nonzero & 0xFF:
        return field948
    s = scan(scan_nodes, None)
    candidate = s if (s != 0 and s < field948) else field948
    v = _qword(record8e8_value, "record8e8_value")
    if v != 0 and v < candidate:
        return v
    return candidate
