"""Python model of node #115 routine 0x5d52e60 (RE-001 drain-and-flush).

The routine takes a holder pointer in rdi. It drains two pending lists,
then repeatedly removes the head record of a hash-linked record set,
emitting one callback per record, until the record count reaches zero,
and finishes with a tail counter decrement, a subobject call and a
tail jump. Callee implementations are call-shape only here: the list
element destructors (0x5f04800, 0x5d8d820), the range builders
(0x5d4a6a0), the guard pair (0x606ca40, 0x60d52f0), the tail subobject
call (0x60d57c0) and the per-record callback (0x5e4b7c0) enter the
model as operations, not as computed results.

Holder fields (offsets pinned, kinds not pinned):
  +0x700  subobject passed to the guard pair
  +0xa10  object passed to the tail subobject call
  +0x1318 record-table base, +0x1320 table modulus, +0x1328 record head,
          +0x1330 record count (qword), +0x1444 tail counter (dword)
  +0x1398/+0x13a0/+0x13a8/+0x13b0/+0x13b8  list A cursor/pair/base/chain/end
  +0x13e8/+0x13f0/+0x13f8/+0x1400/+0x1408  list B cursor/pair/base/chain/end

Record fields: +0x00 next pointer, +0x08 bucket key, +0x10 string A
(ptr/size/capacity at +0x10/+0x18/+0x20), +0x30 string B (at
+0x30/+0x38/+0x40), +0x50 dword callback argument, +0x58 qword callback
argument, +0x60 dword callback argument; records are freed with size
0x68. A string is in short form when its data pointer equals its own
base + 0x10, in which case disposal frees nothing; otherwise disposal
is a sized delete of (pointer, capacity + 1).

Lists are modelled as a sequence of chunks; each chunk is a list of
elements (None for a null slot). Popping the last element of a chunk
frees that chunk's 0x200 buffer (a chunk_reset operation) and popping
continues from the next chunk. The chunk-chain fields themselves are
recorded literally in the packet; their linking invariant is an
assumption, not a pinned claim.

The record-table walk treats the head-field address as a possible
predecessor (HEAD): a bucket slot may hold HEAD, meaning the head
record is that bucket's first element, and storing a successor into
HEAD advances the head. flush returns (ops, state) where state holds
the final head, record count, tail counter and table.
"""

HEAD = "HEAD"

GUARD_OPEN = 0x606CA40
GUARD_CLOSE = 0x60D52F0
DESTROY_A = 0x5F04800
DESTROY_B = 0x5D8D820
BUILD = 0x5D4A6A0
EMIT = 0x5E4B7C0
TAIL_CALL = 0x60D57C0
RECORD_SIZE = 0x68
CHUNK_SIZE = 0x200
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _dword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK32


def _exact_dict(value, name):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _field(record, name):
    _exact_dict(record, "record")
    if name not in record:
        raise ValueError("record is missing field %s" % name)
    return record[name]


def _string_pair(string, label, check_capacity=True):
    if type(string) is not tuple or len(string) != 2:
        raise ValueError(
            "%s string must be an exact (text, capacity) tuple" % label)
    text, heap_cap = string
    if type(text) is not str:
        raise ValueError("%s string text must be an exact string" % label)
    if check_capacity and heap_cap is not None:
        _qword(heap_cap, "string capacity")
    return text, heap_cap


def _dispose_string(label, string):
    """Disposal operation for a (text, heap_capacity_or_None) string."""
    _text, heap_cap = _string_pair(string, label)
    if heap_cap is None:
        return ("dispose_string", label, "short")
    return ("dispose_string", label, "sized",
            (_qword(heap_cap, "string capacity") + 1) & MASK64)


def _pinned(name, expected):
    # HEAD is the bucket predecessor sentinel,
    # GUARD_OPEN/GUARD_CLOSE/EMIT/TAIL_CALL the guard, callback and tail
    # addresses spelled in the emitted ops, DESTROY_A/DESTROY_B/BUILD
    # the recorded destructor and builder callees,
    # RECORD_SIZE/CHUNK_SIZE the freed record and chunk sizes, and
    # MASK64/MASK32 the qword/dword widths keys, counts and the tail
    # counter are read at: rebound or deleted, ops named other callees
    # or sizes, the head sentinel stopped matching bucket slots, or
    # fields were read at the wrong width.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('HEAD', 'HEAD')
    _pinned('GUARD_OPEN', 0x606ca40)
    _pinned('GUARD_CLOSE', 0x60d52f0)
    _pinned('DESTROY_A', 0x5f04800)
    _pinned('DESTROY_B', 0x5d8d820)
    _pinned('BUILD', 0x5d4a6a0)
    _pinned('EMIT', 0x5e4b7c0)
    _pinned('TAIL_CALL', 0x60d57c0)
    _pinned('RECORD_SIZE', 0x68)
    _pinned('CHUNK_SIZE', 0x200)
    _pinned('MASK64', 0xffffffffffffffff)
    _pinned('MASK32', 0xffffffff)

def drain(chunks, label, destroy_size, entry_guard=True):
    _pinned_constants()
    if type(chunks) is not list or type(label) is not str or type(destroy_size) is not int or type(entry_guard) is not bool:
        raise ValueError('drain requires exact list chunks, str label, int destroy_size and bool entry_guard')
    """Drain one pending list; return the operation list.

    chunks is a list of chunks (each a list of elements, None = null
    slot). List A starts with a guard open; list B does not (its first
    pop follows list A's trailing open directly). Every pop is
    followed by a guard close and then the destroy or the null skip,
    and a guard open follows every element; the trailing open reads
    the cursor that sees the end. Popping the last slot of a chunk
    frees that chunk's 0x200 buffer before the guard close.
    """
    if type(label) is not str:
        raise ValueError("label must be an exact string")
    if type(destroy_size) is not int:
        raise ValueError("destroy size must be an exact integer")
    if type(entry_guard) is not bool:
        raise ValueError("entry_guard must be an exact bool")
    ops = []
    if entry_guard:
        ops.append(("guard_open", GUARD_OPEN))
    for chunk in chunks:
        if type(chunk) is not list:
            raise ValueError("chunk must be an exact list")
        if not chunk:
            continue
        for position, element in enumerate(chunk):
            if position == len(chunk) - 1:
                ops.append(("chunk_reset", CHUNK_SIZE))
            ops.append(("guard_close", GUARD_CLOSE))
            if element is None:
                ops.append(("skip_null", label))
            else:
                ops.append(("destroy", label, destroy_size, element))
            ops.append(("guard_open", GUARD_OPEN))
    return ops


def unlink(table, head, record_id, records, modulus):
    _pinned_constants()
    if type(table) is not dict or type(records) is not dict or type(modulus) is not int:
        raise ValueError('unlink requires exact dict table/records and int modulus')
    """Remove record_id from its bucket chain; return (head, ops).

    table maps bucket index to a node id or HEAD. records maps node id
    to a dict with keys "next" and "key". The walk follows next links
    from the bucket slot until a node whose next equals the record;
    that node (or HEAD) is the predecessor. Stores are emitted in the
    binary's order: cross-bucket predecessor store, head store, bucket
    clear, predecessor link.
    """
    _exact_dict(table, "table")
    _exact_dict(records, "records")
    modulus = _qword(modulus, "table modulus")
    if modulus == 0:
        raise ValueError("table modulus must be nonzero")
    if record_id not in records:
        # Static refusal: never render the refused id, whose
        # __repr__ may itself raise instead of this ValueError.
        raise ValueError("record not present")
    key = _qword(_field(records[record_id], "key"), "record key")
    return _unlink(table, head, record_id, records, modulus, key)


def _unlink(table, head, record_id, records, modulus, key):
    ops = []
    record = records[record_id]
    _exact_dict(record, "record")
    index = key % modulus
    bucket_head = table.get(index)

    def nxt(node):
        if node == HEAD:
            return head
        if node not in records:
            raise ValueError("record not present")
        return _field(records[node], "next")

    cur = bucket_head
    while True:
        following = nxt(cur)
        if following == record_id:
            pred = cur
            break
        if following is None:
            raise ValueError("record not present in its bucket chain")
        cur = following
    succ = _field(record, "next")
    if pred == bucket_head:
        if succ is None:
            if pred == HEAD:
                head = succ
                ops.append(("store", ("head",), succ))
            table[index] = None
            ops.append(("store", ("bucket", index), None))
        else:
            succ_index = _qword(_field(records[succ], "key"),
                                "record key") % modulus
            if succ_index != index:
                table[succ_index] = pred
                ops.append(("store", ("bucket", succ_index), pred))
                if bucket_head == HEAD:
                    head = succ
                    ops.append(("store", ("head",), succ))
                table[index] = None
                ops.append(("store", ("bucket", index), None))
        if pred == HEAD:
            head = succ
        else:
            records[pred]["next"] = succ
        ops.append(("store", ("next", pred), succ))
    else:
        if succ is not None:
            succ_index = _qword(_field(records[succ], "key"),
                                "record key") % modulus
            if succ_index != index:
                table[succ_index] = pred
                ops.append(("store", ("bucket", succ_index), pred))
        if pred == HEAD:
            head = succ
        else:
            records[pred]["next"] = succ
        ops.append(("store", ("next", pred), succ))
    return head, ops


def flush(chunks_a, chunks_b, records, table, modulus, head, count,
          tail_counter, build=None):
    """Run the whole 0x5d52e60 behaviour; return (ops, state).

    records maps node id to a dict with keys "next", "key", "str_a",
    "str_b" (each a (text, heap_capacity_or_None) pair), "f50", "f58",
    "f60". table maps bucket index to a node id or HEAD. build, when
    given, maps a record string's text to an output (text,
    heap_capacity_or_None) pair; by default outputs stay in short form.
    """
    _pinned_constants()
    if build is None:
        def build(text):
            return (text, None)
    ops = []
    ops.extend(drain(chunks_a, "A", 0x58, entry_guard=True))
    ops.extend(drain(chunks_b, "B", 0x290, entry_guard=False))
    # The first count check at 0x5d52f80 follows both drains.
    count = _qword(count, "record count")
    # A zero count leaves the contents of records/table, the modulus
    # and build unread, as pinned; a caller may pass modulus None.
    _exact_dict(table, "table")
    _exact_dict(records, "records")
    if modulus is not None:
        _qword(modulus, "table modulus")
    if count:
        # A callable build refuses before the first record instead
        # of crashing raw after the drains.
        if not callable(build):
            raise ValueError("build is not callable")
        records = {k: dict(_exact_dict(v, "record"))
                   for k, v in records.items()}
    table = dict(table)
    while count > 0:
        if head is None:
            raise ValueError("record count nonzero but head is null")
        if head not in records:
            raise ValueError("head record not present")
        record = records[head]
        # String pair shapes are read for the builds; capacities
        # stay unread until disposal, after the callback fields.
        text_a, _cap_a = _string_pair(_field(record, "str_a"), "A",
                                      check_capacity=False)
        text_b, _cap_b = _string_pair(_field(record, "str_b"), "B",
                                      check_capacity=False)
        out_a = _string_pair(build(text_a), "outA")
        ops.append(("build", "A", text_a))
        out_b = _string_pair(build(text_b), "outB")
        ops.append(("build", "B", text_b))
        # Preserve the registers loaded at 0x5d5300d..0x5d53032 before
        # division and unlinking. The record is freed before the callback.
        f58 = _qword(_field(record, "f58"), "f58")
        divisor = _qword(modulus, "table modulus")
        f50 = _dword(_field(record, "f50"), "f50")
        key = _qword(_field(record, "key"), "record key")
        f60 = _dword(_field(record, "f60"), "f60")
        if divisor == 0:
            raise ValueError("table modulus must be nonzero")
        removed = head
        head, link_ops = _unlink(table, head, removed, records, divisor, key)
        ops.extend(link_ops)
        ops.append(_dispose_string("B", record["str_b"]))
        ops.append(_dispose_string("A", record["str_a"]))
        ops.append(("free", RECORD_SIZE, removed))
        count -= 1
        ops.append(("count", count))
        ops.append(("guard_close", GUARD_CLOSE))
        ops.append(("emit", EMIT, f60, out_a[0], out_b[0], f50, f58))
        ops.append(("guard_open", GUARD_OPEN))
        ops.append(_dispose_string("outB", out_b))
        ops.append(_dispose_string("outA", out_a))
    tail_counter = (_dword(tail_counter, "tail counter") - 1) & MASK32
    ops.append(("tail_count", tail_counter))
    ops.append(("tail_call", TAIL_CALL))
    ops.append(("tail_jump", GUARD_CLOSE))
    state = {"head": head, "count": count, "tail_counter": tail_counter,
             "table": table}
    return ops, state
