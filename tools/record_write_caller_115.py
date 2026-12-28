"""Python model of the node #115 record-write caller.

Pinned from the node #115 binary (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
the record-write caller 0x5fc6070..0x5fc6e8b, its sibling record
write 0x5f0f3d0..0x5f0f8c1, the validator 0x5fb9a10..0x5fb9bcb, the
hashmap find-or-insert 0x5fc5e30..0x5fc5fdf with its rehash
0x5fc5cf0..0x5fc5e2d, the map lower_bound 0x5fb7040..0x5fb70d2,
the hash combine 0x5fb70e0..0x5fb7131, the Status move-assign
0x5fb71b0..0x5fb7219, the produce-request init
0x60b21f0..0x60b2262, the strdup helper 0x61cf610..0x61cf64f,
the no-op stub 0x5d54f00..0x5d54f05, the closed-path delegate
0x5fbed30..0x5fbf077 with its counter getter/setter, vector
grow and finalizer, the min-register 0x5f0a1a0..0x5f0a1d0, and
the post-write hook 0x5fb6a60..0x5fb6bbf. The record-write
entry 0x5f0f930, the record insert 0x5f0e890, the varint32
encoder 0x61bd410 and the Status builder 0x61cf670 are pinned
by the #3337/#3330 packets and are injected here as callables;
the 64-bit hash 0x61c3530, the duplicate-detector check
0x5fbe340 and the virtual produce slots are contract-only and
are likewise injected.

Every branch condition below was read off the disassembly with
the AT&T operand order in mind (`cmp src,dst` subtracts src
from dst, so `cmp mem,reg; jb` jumps when reg < mem). The
three magnitude gates that decide the fallback, the sibling
update and the fallback finalizer are therefore: a length
above 0xffffffff is "too large"; an in-place update happens
only when the new value fits (new length <= stored length);
the fallback rolls back only when the built key exceeds the
+0x28 maximum length (a zero maximum disables the check).
"""

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SNAPSHOT_VTABLE = 0x64C92D0
SNAPSHOT_TYPEINFO = 0x96CE30
SNAPSHOT_TYPEINFO_PTR = 0x64C9158
SNAPSHOT_VTABLE_SLOTS = (0x5D484B0, 0x5D484C0, 0x5D484D0, 0x5D54F10, 0x5D54F30)

HASH_SEED = 0xD28AAD72F49BD50B
SIBLING_FOLD_SEED = 0x77A00858DDD37F21
FALLBACK_HASH_SEEDS = (0x0, 0xD28AAD72F49BD50B, 0xA5155AE5E937AA16, 0x4A2AB5CBD26F542C)

CANONICAL_PRODUCT1 = 0x5F04D80
CANONICAL_PRODUCT2 = 0x5D2CA80

VALIDATOR_BAD_CF = "Invalid column family specified in write batch"
FALLBACK_KEY_TOO_LARGE = "key is too large"
FALLBACK_VALUE_TOO_LARGE = "value is too large"
STRING_APPEND_OVERFLOW = "basic_string::append"

U32_MAX = 0xFFFFFFFF
U64_MAX = 0xFFFFFFFFFFFFFFFF
ABORTED_MEMORY_LIMIT = 0x70A  # code byte 0x0a (kAborted), subcode byte 0x07


def _exact(value, name, mask=None):
    # Native code/count words: a bool aliases 0/1, an int
    # subclass masks through its own __and__, and a float/str
    # crashes raw instead of refusing (cf. varint_encode's
    # exact-int guard below).
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value if mask is None else value & mask


def _nonnull(value):
    """A pointer field against null (test reg,reg / cmpq $0x0): None
    and an integer whose low 64 bits are zero are null."""
    if type(value) is int:
        return value & U64_MAX != 0
    # Opaque non-numeric tokens stay live, but a bool/float or
    # int-subclass spelling is a numeric word, not a pointer:
    # True read non-null, False/0.0 spelled the null qword.
    if isinstance(value, (bool, float, complex)) \
            or isinstance(value, int):
        raise ValueError("pointer field must be an exact integer")
    return value is not None


def _code(status):
    """The code byte at Status+0: the caller loads and compares it
    with movzbl / cmpb, so the subcode byte at +1 is not part of it."""
    return _exact(status.code, "status code", 0xFF)


def _bump_tag(owner):
    """addq $0x1,0x8(owner)."""
    owner["count8"] = (_exact(owner.get("count8", 0), "count8") + 1) & U64_MAX


class Status:
    """A 16-byte Status {+0 u32 code, +4 u16 code2, +8 msg ptr}."""

    def __init__(self, code=0, code2=0, msg=None):
        self.code = code
        self.code2 = code2
        self.msg = msg

    def __eq__(self, other):
        return (isinstance(other, Status) and self.code == other.code
                and self.code2 == other.code2 and self.msg == other.msg)

    def __repr__(self):
        return "Status(%#x, %#x, %r)" % (self.code, self.code2, self.msg)


def empty_status():
    return Status(0, 0, None)


def status_move(dst, src):
    """Status move-assign 0x5fb71b0: copy the 6 header bytes and
    the message pointer, zero the source, delete[] the
    destination's old message (modelled as dropping it). A self-move
    returns untouched (cmp %rsi,%rdi / je at 0x5fb71b0)."""
    if dst is src:
        return dst
    dst.code, dst.code2, dst.msg = src.code, src.code2, src.msg
    src.code, src.code2, src.msg = 0, 0, None
    return dst


def status_build(code, msg):
    """Status builder 0x61cf670: Status{code, code2=0, msg}."""
    return Status(_exact(code, "status code"), 0, msg)


def varint_encode(value):
    """Varint32 encoder 0x61bd410: unsigned LEB128, 7 bits per byte."""
    # The value is a dword: True aliased 1 through the mask below.
    if type(value) is not int:
        raise ValueError("varint value must be an exact integer")
    out = bytearray()
    value &= U32_MAX
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def varint_decode(buf, pos=0):
    """0x61bd4f0 returns the next pointer, or NULL without a store.
    Model that as (dword, absolute next position) or None. The
    caller at 0x5f0f4d9 passes the record address plus five as limit.
    """
    # The buffer is a byte string and pos a byte offset: a list
    # spelling decoded as the compact buffer, a bytes subclass
    # can lie about its contents, bytes() compacts a strided view
    # into bytes nobody supplied contiguously, and True aliased
    # offset 1.
    if type(buf) not in (bytes, bytearray, memoryview) or (
            type(buf) is memoryview and (buf.ndim != 1
                                         or not buf.c_contiguous)):
        raise ValueError("varint buffer must be an exact bytes-like slice")
    if type(pos) is not int:
        raise ValueError("varint position must be an exact integer")
    buf = bytes(buf)
    if pos < 0:
        return None
    value = 0
    for shift in range(0, 29, 7):
        if pos >= len(buf):
            return None
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value & U32_MAX, pos
    return None


# Produce-request init 0x60b21f0 (0x90 bytes), as built by the
# caller on the code-1 path: the +0x2c qword is 0x101 as
# initialised and 0x001 after the caller clears its 0x2d byte.
PRODUCE_REQUEST = {
    0x00: 0, 0x08: 0, 0x10: 0, 0x18: 0, 0x20: 0, 0x28: 0,
    0x2C: 0x001, 0x34: 0, 0x38: 0, 0x48: 0, 0x50: 0, 0x58: 0,
    0x68: 0, 0x78: -1, 0x80: 0, 0x84: 4, 0x88: 0x100,
}


def produce_request_init():
    """Produce-request init 0x60b21f0 plus the caller's +0x2c fix."""
    return dict(PRODUCE_REQUEST)


def strdup_into(slot, value):
    """Strdup helper 0x61cf610: allocate a copy of the string and
    store its pointer in slot[0]; returns the slot."""
    # Exact buffer types only: a bytes/bytearray subclass can
    # override __bytes__ and substitute a different string than
    # the buffer it was constructed with.
    if isinstance(value, (bytes, bytearray)) \
            and type(value) not in (bytes, bytearray):
        raise ValueError("strdup value must be exact bytes/bytearray")
    slot[0] = bytes(value) if type(value) in (bytes, bytearray) else value
    return slot


def hash_combine(out, a_data, a_len, b_data, b_len, hash64, seed=HASH_SEED):
    """Hash combine 0x5fb70e0: *out ^= H(seed, a) ^ H(seed, b).
    H is the contract-only 64-bit hash 0x61c3530, injected.
    The combine itself always uses HASH_SEED; the sibling
    fold passes SIBLING_FOLD_SEED."""
    out[0] ^= hash64(a_data, a_len, seed) ^ hash64(b_data, b_len, seed)


def _next_prime(n):
    p = n
    while True:
        if p > 1 and all(p % d for d in range(2, int(p ** 0.5) + 1)):
            return p
        p += 1


class HashMap:
    """The unordered_map at owner+0x110 keyed by handle pointer:
    0x18-byte nodes {next +0x00, key +0x08, value +0x10}."""

    def __init__(self):
        self.buckets = [[]]
        self.count = 1
        self.size = 0
        self.load_factor = 1.0

    def __repr__(self):
        return "HashMap(buckets=%d, size=%d)" % (self.count, self.size)


def hashmap_rehash(table):
    """Rehash 0x5fc5cf0: a new bucket array, nodes reinserted by
    key % new_count. The new count follows the libstdc++
    _Prime_rehash_policy growth (next prime at or above twice
    the old count); the exact prime list is not pinned, only
    the growth and the reinsertion."""
    new_count = _next_prime(2 * table.count)
    new_buckets = [[] for _ in range(new_count)]
    for chain in table.buckets:
        for node in chain:
            new_buckets[node["key"] % new_count].append(node)
    table.buckets = new_buckets
    table.count = new_count


def hashmap_find_or_insert(table, key):
    """Hashmap find-or-insert 0x5fc5e30: returns the value cell
    (a one-element list) of the node for key, creating a node
    with value 0 when absent; rehashes when the load would
    exceed the 1.0 load factor."""
    idx = key % table.count
    for node in table.buckets[idx]:
        if node["key"] == key:
            return node["value_cell"]
    if table.size + 1 > table.count:
        hashmap_rehash(table)
        idx = key % table.count
    node = {"key": key, "value_cell": [0]}
    table.buckets[idx].append(node)
    table.size += 1
    return node["value_cell"]


class RbMap:
    """The std::map at owner+0x70: 0x40-byte nodes, key at +0x20,
    value at +0x28."""

    def __init__(self):
        self.entries = {}

    def __repr__(self):
        return "RbMap(%d entries)" % len(self.entries)


def map_lower_bound(tree, key):
    """Map lower_bound 0x5fb7040: returns (node or None, hint key
    or None) where the hint is the first key >= the searched
    key (the node the insert would attach to)."""
    for k in sorted(tree.entries):
        if k >= key:
            return (tree.entries[k] if k == key else None, k)
    return (None, None)


def map_insert(tree, key):
    """The inline map insert: returns the existing node when the
    key is present, else allocates a 0x40-byte node with the key
    at +0x20 and inserts it."""
    if key in tree.entries:
        return tree.entries[key]
    node = {"key": key, "value": 0}
    tree.entries[key] = node
    return node


def register_min(handle, value):
    """Min-register 0x5f0a1a0: *(handle+0xc38) = min(current,
    value), with 0 treated as unset, via a lock-CAS loop."""
    current = handle.get("reg_c38", 0)
    if current == 0 or value < current:
        handle["reg_c38"] = value


def validate(owner, out, slots):
    """Validator 0x5fb9a10: (owner, arg3, &Status) -> bool.
    slots: slot10() -> bool, slot18() -> int, slot20() ->
    handle, register(handle, value) -> None."""
    if not slots["slot10"]():
        if owner.get("f28"):
            out.code, out.code2, out.msg = 0, 0, None
        else:
            out.code, out.code2, out.msg = 4, 0, VALIDATOR_BAD_CF
        return False
    if owner.get("f30"):
        if owner["f30"] < slots["slot18"]():
            out.code, out.code2, out.msg = 0, 0, None
            return False
    if owner.get("f60") is not None:
        owner["f60"][0] = 1
    if owner.get("f38"):
        handle = slots["slot20"]()
        slots["register"](handle, owner["f38"])
    return True


def fallback(out, obj, arg3, arg4, arg5, hash64):
    """Closed-path delegate 0x5fbed30 with its finalizer
    0x5fbebc0. arg4/arg5 are {"data": bytes, "len8": int};
    obj is {"key": bytearray, "key_size": int, "flags": int,
    "klen28": int, "hashes": list or None}. The std::string at
    obj+0x40 is the key buffer (data pointer +0x40) and key_size
    (+0x48); hashes is the vector behind the pointer at obj+0x30.
    The counter of the 0x5fbb000 getter and 0x5fbbc30 setter is
    not that size: both go through the data pointer to the dword
    at key[8:12], which the append increments."""
    if arg4["len8"] > U32_MAX:
        out.code, out.code2, out.msg = 4, 0, FALLBACK_KEY_TOO_LARGE
        return out
    if arg5["len8"] > U32_MAX:
        out.code, out.code2, out.msg = 4, 0, FALLBACK_VALUE_TOO_LARGE
        return out
    arg3 &= U32_MAX  # mov %edx,%r14d at 0x5fbedf2
    flags_before = obj["flags"]
    count_before = _key_count(obj["key"])
    size_before = obj["key_size"]
    _set_key_count(obj["key"], count_before + 1)
    # push_back at 0x5fbee3d / 0x5fbf038 writes at the string's size.
    if arg3 != 0:
        _key_append(obj, b"\x05" + varint_encode(arg3))
    else:
        _key_append(obj, b"\x01")
    _key_append(obj, varint_encode(arg4["len8"] & U32_MAX))
    _key_append(obj, arg4["data"])
    _key_append(obj, varint_encode(arg5["len8"] & U32_MAX))
    _key_append(obj, arg5["data"])
    obj["flags"] |= 2
    if obj["hashes"] is not None:  # test %r15,%r15 at 0x5fbef47
        # Four-way hash fold over (arg4 bytes, arg5 bytes, the
        # 1-byte 0x01, arg3 as u32) with the pinned seeds.
        folded = hash64(arg4["data"], len(arg4["data"]), FALLBACK_HASH_SEEDS[0])
        folded ^= hash64(arg5["data"], len(arg5["data"]), FALLBACK_HASH_SEEDS[1])
        folded ^= hash64(b"\x01", 1, FALLBACK_HASH_SEEDS[2])
        folded ^= hash64(arg3.to_bytes(4, "little"), 4, FALLBACK_HASH_SEEDS[3])
        obj["hashes"].append(folded)
    # Finalizer 0x5fbebc0: a zero +0x28 maximum disables the
    # check; a built key longer than the maximum rolls the
    # append back and reports Aborted(MemoryLimit).
    if obj["klen28"] != 0 and obj["key_size"] > obj["klen28"]:
        obj["key_size"] = size_before
        _set_key_count(obj["key"], count_before)
        if obj["hashes"] is not None:
            # movslq 0x10(%rbx),%rcx at 0x5fbec29: the vector is
            # resized to the saved counter, zero-filled when shorter.
            if count_before >> 31:
                raise ValueError("saved counter is negative as a size")
            kept = obj["hashes"][:count_before]
            obj["hashes"] = kept + [0] * (count_before - len(kept))
        obj["flags"] = flags_before
        out.code, out.code2, out.msg = ABORTED_MEMORY_LIMIT, 0, None
        return out
    out.code, out.code2, out.msg = 0, 0, None
    return out


def _key_count(key):
    """Getter 0x5fbb000: mov 0x40(%rdi),%rax; mov 0x8(%rax),%eax."""
    return int.from_bytes(key[8:12].ljust(4, b"\0"), "little")


def _set_key_count(key, count):
    """Setter 0x5fbbc30: mov %esi,0x8(%rax), a dword store."""
    key.extend(bytes(max(0, 12 - len(key))))
    key[8:12] = (count & U32_MAX).to_bytes(4, "little")


def _key_append(obj, data):
    """std::string append: overwrite the buffer from the string's
    size, extending it as needed, and advance the size."""
    key, size = obj["key"], obj["key_size"]
    key.extend(bytes(max(0, size - len(key))))
    key[size:size + len(data)] = data
    obj["key_size"] = size + len(data)


def sibling_write(out, handle, tag, direct, key, value, arg7, slots):
    """Sibling record write 0x5f0f3d0..0x5f0f8c1. key/value are
    {"data": bytes, "len8": int} slices; the record layout is
    varint(length) + payload (last 8 bytes = trailer) +
    varint(value length) + value bytes. slots: key_build(key,
    tag) -> bytes; product1_slot90() / product1_slot98() ->
    object; product1_slot10(obj, key) -> bool;
    product1_slot18(obj) -> bytes (the found record);
    product2_slot10(obj, key) / product2_slot98(obj, key) ->
    bool; value_length(record, pos) -> int; bucket(handle,
    key) -> int; wrlock(b) / unlock(b); notify(obj, a, b);
    hash64(data, length, seed) -> int; resolve(handle, fold,
    key, value, value_end, typ, hi); validate(out, handle,
    record, trailer_hi, value, value_end); insert(out,
    handle, tag, direct, key, value, arg7, flag, node_value,
    hashmap_slot) -> Status. insert and resolve take the caller's
    key slice (%r13, saved at 0x5f0f3e8), not the built lookup key."""
    direct &= 0xFF  # cmp %al,-0x158(%rbp) / movzbl at 0x5f0f59a
    key_bytes = slots["key_build"](key, tag)
    prod1 = handle["product1"]
    if prod1["vtable_slot98"] == CANONICAL_PRODUCT1:
        found_obj = slots["product1_slot90"]()
    else:
        found_obj = slots["product1_slot98"]()
    if not slots["product1_slot10"](found_obj, key_bytes):
        return slots["insert"](out, handle, tag, direct, key,
                               value, arg7, 0, 0, 0)
    record = slots["product1_slot18"](found_obj)
    prefix = varint_decode(record)
    if prefix is None:
        # Model input boundary. No native corrupt-record policy inferred.
        raise ValueError("invalid record length prefix")
    length, consumed = prefix
    if length < 8 or consumed + length > len(record):
        # 0x5f0f4fe subtracts 8 for the trailer and 0x5f0f582 loads the
        # qword at payload + length - 8; refuse short/truncated records
        # rather than letting Python negative/clamped slices fabricate a trailer.
        raise ValueError("truncated record payload")
    payload = record[consumed:consumed + length]
    prod2 = handle["product2"]
    if prod2["vtable_slot98"] == CANONICAL_PRODUCT2:
        ok = slots["product2_slot10"](prod2["sub20"], key_bytes)
    else:
        ok = slots["product2_slot98"](prod2, key_bytes)
    if not ok:
        return slots["insert"](out, handle, tag, direct, key,
                               value, arg7, 0, 0, 0)
    trailer = int.from_bytes(payload[length - 8:length], "little")
    if trailer & 0xFF != direct:
        return slots["insert"](out, handle, tag, direct, key,
                               value, arg7, 0, 0, 0)
    stored_len = slots["value_length"](record, consumed + length)
    new_len = len(value["data"])
    if new_len > stored_len:
        return slots["insert"](out, handle, tag, direct, key,
                               value, arg7, 0, 0, 0)
    # In-place update: re-encode the new value length at the
    # value position, then memcpy the new value over the old
    # one (the new value fits, so it fully covers the old).
    pos = consumed + length
    old_varint_len = len(varint_encode(stored_len))
    new_record = (record[:pos] + varint_encode(new_len) + value["data"]
                  + record[pos + old_varint_len + stored_len:])
    bucket = slots["bucket"](handle, key_bytes)
    slots["wrlock"](bucket)
    handle["record"] = new_record
    if _nonnull(handle.get("slot50")):
        slots["notify"](handle["slot50"], 1, 0x27)
    value_end = pos + len(varint_encode(new_len)) + new_len
    if arg7 is None:
        slots["resolve"](handle, None, key, value, value_end,
                         trailer & 0xFF, trailer >> 8)
        out.code, out.code2, out.msg = 0, 0, None
    else:
        fold = [arg7[0]]
        hash_combine(fold, tag.to_bytes(8, "little"), 8,
                     (trailer >> 8).to_bytes(8, "little"), 8,
                     slots["hash64"], seed=SIBLING_FOLD_SEED)
        slots["resolve"](handle, fold[0], key, value, value_end,
                         trailer & 0xFF, trailer >> 8)
        # 0x5f0f684/0x5f0f6e6 overwrite the record buffer in place before
        # 0x5f0f818 validates %r15 up to value_end; pass new_record.
        slots["validate"](out, handle, new_record, trailer >> 8, value,
                          value_end)
    slots["unlock"](bucket)
    return out


def post_hook(owner, slots):
    """Post-write hook 0x5fb6a60..0x5fb6bbf (contract-level).
    slots: slot30() -> object; flush_once(obj) (0x5ed88c0);
    check_fn(obj) -> bool (0x5f13440); size_fn(obj, total) ->
    int (0x5f13430); slot78(obj) -> int; flush(obj, arg)
    (0x5f44db0)."""
    if _nonnull(owner.get("f18")):
        state = slots["slot30"]()
        if state.get("field_c68") == 1:
            # lock cmpxchg 1 -> 2: only the thread that wins
            # the swap runs the once-flush.
            state["field_c68"] = 2
            slots["flush_once"](owner["f18"])
    if _nonnull(owner.get("f20")):
        p = slots["slot30"]()
        limit = p.get("field_5f8", 0) & U64_MAX
        if limit == 0:
            return
        if not slots["check_fn"](p.get("field_8f0")):
            return
        state = p.get("state_8e8", {})
        total = (slots["slot78"](state.get("f_a50"))
                 + slots["slot78"](state.get("f_a58"))
                 + state.get("f_a00", 0))
        # 0x5fb6b54..0x5fb6b5f add in 64-bit registers; 0x5fb6b62
        # compares the wrapped sum unsigned.
        total &= U64_MAX
        total = (total + slots["size_fn"](p.get("field_8f0"), total)) & U64_MAX
        if total < limit:
            return
        if p.get("field_8f1", 0) == 0:
            # lock cmpxchg 0 -> 1: only the thread that wins
            # the swap runs the threshold flush.
            p["field_8f1"] = 1
            slots["flush"](owner["f20"], p)


def _produce(owner, arg3, arg4, arg5, arg7, slots, handle):
    """The code-1 produce path at 0x5fc6468: build a
    rocksdb::SnapshotImpl (vtable 0x64c92d0, tag = the owner's
    +0x8, flag 1) and a 0x90-byte request, resolve the produce
    pointer through virtual slot 0x28 (or slot 0x3e8 when it
    is null), call virtual slot 0xe8, then dispatch on the
    handle's +0x40 function pointer. Returns the err Status
    that the shared tail then processes. When the produce
    object is null or the +0x30 field is set, the outcome is
    Status code 3; slot 0x28 has already run by then."""
    snapshot = {"vtable": SNAPSHOT_VTABLE, "tag": owner.get("count8", 0),
                "flag": 1, "typeinfo": SNAPSHOT_TYPEINFO,
                "typeinfo_ptr": SNAPSHOT_TYPEINFO_PTR,
                "slots": SNAPSHOT_VTABLE_SLOTS}
    request = produce_request_init()
    request["snapshot"] = snapshot
    # The two stack strings are out-parameters: slot 0xe8 fills
    # key_slot and the +0x40 function fills str_a, so both are
    # mutable here and read back after those calls.
    str_a = request["str_a"] = bytearray()  # the -0xf0 string
    request["str_b"] = b""  # the -0x100 string (first byte 0)
    key_slot = bytearray()  # the -0x110 string (points at -0x100)
    # 0x5fc64fb calls slot 0x28 before 0x5fc6508 loads owner+0x40
    # and 0x5fc6525 tests owner+0x30.
    p = slots["slot28"](owner["opts10"])
    if not _nonnull(owner.get("f40")) or owner.get("f30"):
        return Status(3, 0, None)
    if not _nonnull(p):
        p = slots["slot3e8"](owner["f40"])
    produce = slots["slot_e8"](owner["f40"], request, p, arg4, key_slot)
    if _code(produce) > 1:
        result = Status(produce.code, produce.code2, None)
        if produce.msg is not None:
            slot = [None]
            strdup_into(slot, produce.msg)
            result.msg = slot[0]
        return result
    # Code <= 1: the err Status is cleared and the +0x40
    # function pointer is called. Code 0 passes the key-slot
    # string and its size; code 1 passes nulls.
    fn = slots["slot40_fn"]
    if _code(produce) == 0:
        # 0x5fc6b53/0x5fc6b5a load the size and data after the call.
        string_arg, int_arg = key_slot, len(key_slot) & U32_MAX
    else:
        string_arg, int_arg = None, None
    ret = fn(string_arg, int_arg, arg5, str_a) & U32_MAX
    if ret not in (1, 2):
        # cmp $0x1 / cmp $0x2 at 0x5fc6baf / 0x5fc6bb8; every other
        # value goes to 0x5fc6bc1 without an insert.
        return Status(0, 0, None)
    # Return 1 or 2: re-insert the record with the value struct
    # built from the string/int pair the return selects (1:
    # the key-slot string; 2: str_a, loaded after the call at
    # 0x5fc6d9f/0x5fc6da6). The hash-combine's first cell is
    # *arg7 when arg7 is given;
    # with a null arg7 the combine is skipped and the insert's
    # stack arguments are all zero. The insert's type argument
    # is 1 in both cases.
    if ret == 1:
        pair = (bytes(key_slot), len(key_slot) & U32_MAX)
    else:
        pair = (bytes(str_a), len(str_a))
    if arg7 is not None:
        combined = [arg7[0]]
        hash_combine(combined, arg5["data"], arg5["len8"],
                     pair[0], pair[1], slots["hash64"])
        insert_arg7 = combined
    else:
        insert_arg7 = None
    value_struct = {"string": pair[0], "int": pair[1]}
    insert_status = Status()
    slots["record_insert"](insert_status, handle, owner.get("count8", 0),
                           1, arg4, value_struct, insert_arg7, 0, 0, 0)
    if _code(insert_status) == 0 and _nonnull(handle.get("slot50")):
        slots["notify"](handle["slot50"], 1, 0x25)
    return insert_status


def record_write_caller(out, owner, arg3, arg4, arg5, direct, arg7, slots):
    """Record-write caller 0x5fc6070..0x5fc6e8b.
    owner: {"b1": closed flag, "a0": delegate object or None,
    "b0": flag byte, "count8": tag, "opts10": options object,
    "f18"/"f20": post-hook objects, "f28": flag, "f30": limit,
    "f38": register value, "f48": map present, "f49": map
    initialised, "f60": one-element list or None, "f101":
    hashmap used, "f102": hashmap initialised, "map70":
    RbMap, "hashmap110": HashMap, "f40": produce object}.
    arg4/arg5: {"data": bytes, "len8": int} slices. slots:
    the validate/fallback/hash64/slot20/sibling_write/
    record_write/record_insert/post_hook/check/produce/
    slot28/slot3e8/slot_e8/slot40_fn callables, plus an
    optional on_complete callback (the -0x88 slot, never
    written in the function: its construction site is not
    pinned, so it defaults to unset). -0x88 is +0x48 of the
    produce request, so only the produce path tests and calls
    it (0x5fc65c0..0x5fc65db), before the shared tail."""
    result = _record_write_caller_inner(owner, arg3, arg4, arg5,
                                        direct, arg7, slots)
    return status_move(out, result)


def _record_write_caller_inner(owner, arg3, arg4, arg5, direct, arg7, slots):
    direct &= 0xFF  # cmpb / movzbl of the -0x1d0 spill
    # Closed path: delegate and return.
    if owner.get("b1") and _nonnull(owner.get("a0")):
        st = Status()
        fallback(st, owner["a0"], arg3, arg4, arg5, slots["hash64"])
        return st
    # Validation.
    err = Status()
    if not validate(owner, err, slots):
        if _code(err) != 0:
            return err
        if _nonnull(owner.get("a0")):
            fb = Status()
            fallback(fb, owner["a0"], arg3, arg4, arg5, slots["hash64"])
            if _code(fb) != 0:
                return fb
            if slots["check"](owner, arg3, arg4) == owner.get("b0", 0):
                _bump_tag(owner)
            return err
        if owner.get("b0", 0) == 0:
            _bump_tag(owner)
        return err
    handle = slots["slot20"]()
    if handle.get("flag31"):
        if not _nonnull(handle.get("slot40")) or direct != 1:
            st = Status()
            slots["sibling_write"](st, handle, owner.get("count8", 0),
                                   direct, arg4, arg5, arg7)
            return _common_tail_status(owner, arg3, arg4, arg5, slots, st)
        st = Status()
        slots["record_write"](st, handle, owner.get("count8", 0),
                              direct, arg4, arg5, arg7)
        if _code(st) == 1:
            st = _produce(owner, arg3, arg4, arg5, arg7, slots, handle)
            if slots.get("on_complete") is not None:
                slots["on_complete"](3)
        return _common_tail_status(owner, arg3, arg4, arg5, slots, st)
    # Fresh handle: hashmap find-or-insert, then the std::map
    # insert, then the record insert.
    if not owner.get("f101"):
        # cmpb $0x0,0x101 / je 0x5fc6820: a clear byte means no hashmap.
        hashmap_slot = None
    else:
        if not owner.get("f102"):
            owner["hashmap110"] = HashMap()
            owner["f102"] = True
        hashmap_slot = hashmap_find_or_insert(owner["hashmap110"],
                                              handle["id"])
    if owner.get("f48"):
        if not owner.get("f49"):
            owner["map70"] = RbMap()
            owner["f49"] = True
        # The insert gets the node's +0x28 value address (add $0x28,%rbx
        # at 0x5fc6741), modelled as the node itself. The flag is +0x49
        # for a node found (0x5fc618a), +0x48 for a new one (0x5fc673c).
        found = handle["id"] in owner["map70"].entries
        node = map_insert(owner["map70"], handle["id"])
        flag = owner["f49"] if found else owner["f48"]
    else:
        # 0x5fc6960 xor %ebx,%ebx skips that add: null, with flag 0.
        node = None
        flag = 0
    st = Status()
    slots["record_insert"](st, handle, owner.get("count8", 0), direct,
                           arg4, arg5, arg7, flag, node, hashmap_slot)
    return _common_tail_status(owner, arg3, arg4, arg5, slots, st)


def _common_tail_status(owner, arg3, arg4, arg5, slots, st):
    """The shared tail as a Status (the move into the caller's
    out happens in record_write_caller)."""
    if _code(st) == 0x0D:
        if owner.get("b0", 0) != 0:
            _bump_tag(owner)
        return st
    if _code(st) == 0:
        if owner.get("b0", 0) == 0:
            _bump_tag(owner)
        post_hook(owner, slots)
        if _nonnull(owner.get("a0")):
            fb = Status()
            fallback(fb, owner["a0"], arg3, arg4, arg5, slots["hash64"])
            return fb
        return st
    return st
