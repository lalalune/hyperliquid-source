"""Python model of node #115's insert helper 0x5f90bb0.

Implements the semantics pinned by
research/work-items/RE-001-insert-helper-5f90bb0-115. The window is
the inlined-insert body of a libstdc++ ``_Hashtable<u64, u64,
Identity, equal_to<u64>, hash<u64>, _Mod_range_hashing,
_Default_ranged_hash, _Prime_rehash_policy, _Hashtable_traits<false,
true, true>>`` (vendor window node115-vendor-5f90bb0; the twin copy
at 0x5da0640 differs only inside relative branch displacement
fields). It takes the table in rdi and a pointer to the key in rsi
(the consumer passes a holder whose first qword is the key) and
returns the node pointer in rax with a flag in dl: 1 when the key
was inserted by this call, 0 when it was already present. The hash
is the identity: the bucket of a key is ``key % bucket_count``
(unsigned divide). Both observed consumers (0x5f90f9c inside walk
0x5f90da0, 0x5f91217 inside getter 0x5f91010) ignore the result.

State shape (plain dict, offsets modelled as addresses):

- ``this`` is implicit. Addresses are integers in a flat space that
  starts at the table base: the before-begin slot owner (the value
  stored in a bucket slot when the bucket's first node is the list
  head) is ``BB = 0x10`` (the address of the +0x10 field itself),
  and the inline single-bucket storage is ``SINGLE = 0x30`` (the
  address of the +0x30 field). Nodes and heap bucket arrays are
  bump-allocated from ``ALLOC_BASE = 0x10000``: 0x10 bytes per node,
  ``8 * count`` bytes per bucket array, sizes rounded up to 16,
  mirroring the harness allocator so model and emulated addresses
  agree one to one.
- ``nodes`` maps a node address to ``{"next": addr | None,
  "key": int}``, mirroring the 16-byte node (next at +0x0, key at
  +0x8).
- ``buckets`` is the list of slot values for the current bucket
  array; a slot is None, ``BB``, or a node address (the node whose
  ``next`` is the bucket's first node). ``buckets_ptr`` is ``SINGLE``
  or the array's allocation address.
- ``bucket_count``, ``element_count``, ``next_resize`` are ints;
  ``max_load_factor`` is the float stored at +0x20 (the model keeps
  the Python float; callers pass values exactly representable in
  binary32).
- ``head`` mirrors the qword at +0x10 (before-begin's next).

The rehash-policy callee ``_M_need_rehash`` (PLT 0x63f0ef0) is an
external libstdc++ function, not a body in this binary; the model
implements the algorithm as executed by the runtime library
(probed against the host ``libstdc++.so.6`` symbol of the same
mangled name over the full test grid): with ``total = element_count
+ n_ins``, if ``total <= next_resize`` the answer is no; otherwise
``min_bkts`` is ``11.0 / max_load_factor`` when ``next_resize == 0``
and ``total <= 10``, else ``total / max_load_factor``; if
``min_bkts < bucket_count`` the answer is no and ``next_resize``
becomes the truncated double product ``bucket_count *
max_load_factor``; else the table grows to the first prime in the
policy list strictly above ``max(int(min_bkts), 2 * bucket_count)``
and ``next_resize`` becomes ``int(new_count * max_load_factor)``.
The prime list below is the policy's list, extracted from the
runtime library's ``__prime_list`` symbol.

The rehash body 0x5da04d0 is modelled on its success path only:
allocate and zero the new array (or reuse the inline slot when the
new count is 1), detach the list, then re-link each node in
original list order - after its bucket's current slot owner when
the slot is taken, otherwise as the new list head with the
previous-bucket slot fixup the body performs - free the old array
unless it was the inline slot, and adopt the new count. Its
exception path (restore ``next_resize`` from the caller's saved
copy and rethrow) and the helper's own cleanup pad are documented
in the packet README and not modelled.

Model-side notes (not binary behavior, stated explicitly): the
binary's empty-count find phase scans the whole list from the head;
on a well-formed table that state (count 0 with nodes present) does
not arise from these operations alone, but the model follows the
binary anyway. The binary's defensive re-test of the found node
pointer for null (0x5f90c34) is unreachable on a well-formed table
and is not modelled. The key is the first qword of the holder the
consumer passes, read at native width: bits above bit 63 never
participate, so a wide key inserts (or finds) its low qword.
"""

import math

MASK64 = (1 << 64) - 1
BB = 0x10
SINGLE = 0x30
ALLOC_BASE = 0x10000

# The libstdc++ _Prime_rehash_policy prime list, extracted from the
# runtime library's __prime_list symbol (see module docstring).
PRIMES = (
    2, 3, 5, 7, 11, 13,
    17, 19, 23, 29, 31, 37,
    41, 43, 47, 53, 59, 61,
    67, 71, 73, 79, 83, 89,
    97, 103, 109, 113, 127, 137,
    139, 149, 157, 167, 179, 193,
    199, 211, 227, 241, 257, 277,
    293, 313, 337, 359, 383, 409,
    439, 467, 503, 541, 577, 619,
    661, 709, 761, 823, 887, 953,
    1031, 1109, 1193, 1289, 1381, 1493,
    1613, 1741, 1879, 2029, 2179, 2357,
    2549, 2753, 2971, 3209, 3469, 3739,
    4027, 4349, 4703, 5087, 5503, 5953,
    6427, 6949, 7517, 8123, 8783, 9497,
    10273, 11113, 12011, 12983, 14033, 15173,
    16411, 17749, 19183, 20753, 22447, 24281,
    26267, 28411, 30727, 33223, 35933, 38873,
    42043, 45481, 49201, 53201, 57557, 62233,
    67307, 72817, 78779, 85229, 92203, 99733,
    107897, 116731, 126271, 136607, 147793, 159871,
    172933, 187091, 202409, 218971, 236897, 256279,
    277261, 299951, 324503, 351061, 379787, 410857,
    444487, 480881, 520241, 562841, 608903, 658753,
    712697, 771049, 834181, 902483, 976369, 1056323,
    1142821, 1236397, 1337629, 1447153, 1565659, 1693859,
    1832561, 1982627, 2144977, 2320627, 2510653, 2716249,
    2938679, 3179303, 3439651, 3721303, 4026031, 4355707,
    4712381, 5098259, 5515729, 5967347, 6456007, 6984629,
    7556579, 8175383, 8844859, 9569143, 10352717, 11200489,
    12117689, 13109983, 14183539, 15345007, 16601593, 17961079,
    19431899, 21023161, 22744717, 24607243, 26622317, 28802401,
    31160981, 33712729, 36473443, 39460231, 42691603, 46187573,
    49969847, 54061849, 58488943, 63278561, 68460391, 74066549,
    80131819, 86693767, 93793069, 101473717, 109783337, 118773397,
    128499677, 139022417, 150406843, 162723577, 176048909, 190465427,
    206062531, 222936881, 241193053, 260944219, 282312799, 305431229,
    330442829, 357502601, 386778277, 418451333, 452718089, 489790921,
    529899637, 573292817, 620239453, 671030513, 725980837, 785430967,
    849749479, 919334987, 994618837, 1076067617, 1164186217, 1259520799,
    1362662261, 1474249943, 1594975441, 1725587117, 1866894511, 2019773507,
    2185171673, 2364114217, 2557710269, 2767159799, 2993761039, 3238918481,
    3504151727, 3791104843, 4101556399, 4294967291, 6442450933, 8589934583,
    12884901857, 17179869143, 25769803693, 34359738337, 51539607367, 68719476731,
    103079215087, 137438953447, 206158430123, 274877906899, 412316860387, 549755813881,
    824633720731, 1099511627689, 1649267441579, 2199023255531, 3298534883309, 4398046511093,
    6597069766607, 8796093022151, 13194139533241, 17592186044399, 26388279066581, 35184372088777,
    52776558133177, 70368744177643, 105553116266399, 140737488355213, 211106232532861, 281474976710597,
    562949953421231, 1125899906842597, 2251799813685119, 4503599627370449, 9007199254740881, 18014398509481951,
    36028797018963913, 72057594037927931, 144115188075855859, 288230376151711717, 576460752303423433, 1152921504606846883,
    2305843009213693951, 4611686018427387847, 9223372036854775783, 18446744073709551557,
)

def _is_null_qword(value):
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _u64(value):
    if type(value) is not int:
        raise ValueError("key must be an exact integer")
    return value & MASK64


def _exact_count(value, name):
    # Bucket/element counts are qwords: bool/float spellings
    # never alias, wide values wrap.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _exact_factor(value):
    # max_load_factor is a native double: bool never aliases 1.0,
    # and an exact int past the double range refuses instead of
    # crashing raw in float().
    if type(value) not in (int, float):
        raise ValueError("max_load_factor must be a number")
    try:
        value = float(value)
    except OverflowError:
        raise ValueError("max_load_factor past the double range")
    if not math.isfinite(value) or value <= 0:
        raise ValueError("max_load_factor must be positive and finite")
    return value


def _truncated_product(count, factor):
    """``int(count * factor)`` at next_resize's qword width.

    The product is a double: a non-finite product has no size_t
    spelling and refuses, and a finite product past bit 63 wraps
    like the other qword fields instead of being stored wider
    than the field.
    """
    product = count * factor
    if not math.isfinite(product):
        raise ValueError("next_resize product is not finite")
    return int(product) & MASK64


def next_prime_above(n):
    """First policy-list prime strictly greater than ``n``."""
    # The growth target is a computed quantity (int(min_bkts) or
    # twice the bucket count), not a stored qword field, so it
    # must not wrap at 64 bits: masking 2**64 spelled the target
    # as 0 and "grew" the table to 2 buckets.
    if type(n) is not int or n < 0:
        raise ValueError("growth target must be a non-negative "
                         "exact integer")
    for p in PRIMES:
        if p > n:
            return p
    raise ValueError("growth target %r past the modelled prime prefix" % (n,))


def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name,
    # so plain subscript would read the field from a key that is
    # not the field name. Only an exact str key spells the field;
    # anything else is refused like a missing field.
    if not any(type(key) is str and key == name for key in record):
        raise ValueError("missing field %r" % name)
    return record[name]


def _check_store_key(record, name):
    # A pre-existing respelled key would keep the store under that
    # spelling (the exact-key store lands in the same slot).
    if any(key == name and type(key) is not str for key in record):
        raise ValueError("%s key is not an exact str" % name)


def need_rehash(state, n_bkt, n_elt, n_ins):
    """_Prime_rehash_policy::_M_need_rehash as executed by libstdc++.

    Mutates ``state["next_resize"]`` exactly where the library does
    and returns ``(grow, new_bucket_count)``; the count is 0 when
    ``grow`` is False.
    """
    # Validate every count/factor before next_resize can move.
    # The state is the documented plain dict (a partial probe dict
    # carrying just the two policy fields is fine); anything else
    # refuses instead of crashing raw on the subscript or letting
    # a dict subclass spell the fields through its own accessors.
    if type(state) is not dict or "max_load_factor" not in state \
            or "next_resize" not in state:
        raise ValueError("state must be an exact dict carrying "
                         "max_load_factor and next_resize")
    mlf = _exact_factor(_field(state, "max_load_factor"))
    n_bkt = _exact_count(n_bkt, "bucket count")
    n_elt = _exact_count(n_elt, "element count")
    n_ins = _exact_count(n_ins, "insert count")
    next_resize = _exact_count(_field(state, "next_resize"),
                               "next_resize")
    _check_store_key(state, "next_resize")
    total = (n_elt + n_ins) & MASK64  # size_t addition wraps
    if total <= next_resize:
        return (False, 0)
    if next_resize == 0 and total <= 10:
        min_bkts = 11.0 / mlf
    else:
        min_bkts = total / mlf
    # A subnormal factor makes the quotient overflow the double
    # range; int(inf) would crash raw, so refuse before any
    # next_resize store. A finite but huge quotient is refused
    # by next_prime_above's prime-prefix bound, also pre-store.
    if not math.isfinite(min_bkts):
        raise ValueError("minimum bucket count is not finite")
    if min_bkts < n_bkt:
        state["next_resize"] = _truncated_product(n_bkt, mlf)
        return (False, 0)
    new_count = next_prime_above(max(int(min_bkts), 2 * n_bkt))
    state["next_resize"] = _truncated_product(new_count, mlf)
    return (True, new_count)


def new_table(max_load_factor=1.0):
    """A default-constructed table: one inline bucket, empty list."""
    max_load_factor = _exact_factor(max_load_factor)
    return {
        "nodes": {},
        "buckets": [None],
        "buckets_ptr": SINGLE,
        "bucket_count": 1,
        "head": None,
        "element_count": 0,
        "max_load_factor": max_load_factor,
        "next_resize": 0,
        "alloc_next": ALLOC_BASE,
    }


def _alloc(state, size):
    size = _exact_count(size, "allocation size")
    addr = _exact_count(state["alloc_next"], "alloc_next")
    state["alloc_next"] = (addr + ((size + 15) & ~15)) & ((1 << 64) - 1)
    return addr


def _slot_next(state, slot):
    if slot == BB:
        return state["head"]
    return state["nodes"][slot]["next"]


def _set_slot_next(state, slot, value):
    if slot == BB:
        state["head"] = value
    else:
        state["nodes"][slot]["next"] = value


def _rehash(state, new_count, saved_state):
    """Rehash body 0x5da04d0, success path (see module docstring).

    ``saved_state`` is the caller's saved ``next_resize``; the body
    reads it only on its exception path, so it is accepted and
    unused here.
    """
    if new_count == 1:
        new_ptr = SINGLE
        new_buckets = [None]
    else:
        new_ptr = _alloc(state, 8 * new_count)
        new_buckets = [None] * new_count
    old_ptr = state["buckets_ptr"]
    node = state["head"]
    state["head"] = None
    prev_bkt = 0
    while not _is_null_qword(node):
        nxt = state["nodes"][node]["next"]
        bkt = _u64(state["nodes"][node]["key"]) % new_count
        slot = new_buckets[bkt]
        if not _is_null_qword(slot):
            state["nodes"][node]["next"] = _slot_next(state, slot)
            _set_slot_next(state, slot, node)
        else:
            state["nodes"][node]["next"] = state["head"]
            state["head"] = node
            new_buckets[bkt] = BB
            if not _is_null_qword(state["nodes"][node]["next"]):
                new_buckets[prev_bkt] = node
            prev_bkt = bkt
        node = nxt
    # Adopting the new array frees the old one unless it was inline;
    # the addresses stay allocated in the model either way.
    state["buckets"] = new_buckets
    state["buckets_ptr"] = new_ptr
    state["bucket_count"] = new_count


def _validate_state(state, bucket_count):
    """Refuse a malformed table state before insert mutates it.

    The documented state is a plain dict carrying exactly the
    modelled fields: ``nodes`` is a plain dict of plain
    ``{"next", "key"}`` node dicts, ``buckets`` is a plain list
    with one slot per bucket, and ``head``/slot/``next`` links
    name nodes that exist. Without this gate a tuple/short
    ``buckets``, a non-dict ``nodes`` or a dangling link was only
    discovered after the new node had been allocated (and
    ``next_resize`` possibly moved by need_rehash), leaving an
    orphan node in the table and the element count unincremented;
    a cyclic ``next`` chain hung the find phase outright, and an
    ``alloc_next`` naming a live node overwrote that node.
    """
    fields = {"nodes", "buckets", "buckets_ptr", "bucket_count",
              "head", "element_count", "max_load_factor",
              "next_resize", "alloc_next"}
    if type(state) is not dict or set(state) != fields or any(
            type(key) is not str for key in state):
        raise ValueError("state must be an exact dict with the "
                         "documented table fields")
    nodes = state["nodes"]
    buckets = state["buckets"]
    if type(nodes) is not dict:
        raise ValueError("nodes must be an exact dict")
    if type(buckets) is not list or len(buckets) != bucket_count:
        raise ValueError("buckets must be an exact list with one "
                         "slot per bucket")
    _exact_count(state["buckets_ptr"], "buckets_ptr")
    alloc_next = _exact_count(state["alloc_next"], "alloc_next")
    if alloc_next in nodes:
        raise ValueError("alloc_next names a live node")
    for addr, node in nodes.items():
        if type(addr) is not int or type(node) is not dict \
                or set(node) != {"next", "key"} or any(
                    type(key) is not str for key in node):
            raise ValueError("node must be an exact "
                             "{'next', 'key'} dict at an exact "
                             "integer address")
        _u64(node["key"])
        nxt = node["next"]
        if not _is_null_qword(nxt) and (type(nxt) is not int
                                        or nxt not in nodes):
            raise ValueError("node next link is dangling")
    # The next links form the one list: a cycle anywhere in it
    # never reaches the null the find/rehash walks stop at.
    for addr in nodes:
        seen = set()
        cur = addr
        while not _is_null_qword(cur):
            if cur in seen:
                raise ValueError("node next chain is cyclic")
            seen.add(cur)
            cur = nodes[cur]["next"]
    head = state["head"]
    if not _is_null_qword(head) and (type(head) is not int
                                     or head not in nodes):
        raise ValueError("head link is dangling")
    # The next links form the one list from the head: a node
    # no head walk reaches is invisible to the find phase, so
    # its key inserted a second time as a duplicate. Refuse
    # orphan nodes before insert mutates anything.
    reachable = set()
    cur = head
    while not _is_null_qword(cur):
        reachable.add(cur)
        cur = nodes[cur]["next"]
    if reachable != set(nodes):
        raise ValueError("node list holds orphan nodes")
    for slot in buckets:
        if not _is_null_qword(slot) and (type(slot) is not int or (
                slot != BB and slot not in nodes)):
            raise ValueError("bucket slot link is dangling")
    return nodes


def insert(state, key):
    """Insert helper 0x5f90bb0: insert ``key`` if absent.

    Returns ``(node_address, inserted)`` mirroring the rax/dl pair.
    """
    # Validate key and every stored field need_rehash/_alloc will
    # read into locals first, so a refused insert mutates nothing
    # (not even the spelling of element_count).
    key = _u64(key)
    if type(state) is not dict:
        raise ValueError("state must be an exact dict with the "
                         "documented table fields")
    element_count = _exact_count(state.get("element_count"),
                                 "element count")
    bucket_count = _exact_count(state.get("bucket_count"),
                                "bucket count")
    if bucket_count == 0:
        raise ValueError("bucket count must be nonzero")
    _exact_factor(state.get("max_load_factor"))
    _exact_count(state.get("next_resize"), "next_resize")
    _exact_count(state.get("alloc_next"), "alloc_next")
    nodes = _validate_state(state, bucket_count)
    stored_counts = (state["element_count"], state["bucket_count"])
    state["element_count"] = element_count
    state["bucket_count"] = bucket_count
    if state["element_count"] != 0:
        bkt = key % state["bucket_count"]
        slot = state["buckets"][bkt]
        if not _is_null_qword(slot):
            node = _slot_next(state, slot)
            while True:
                if _u64(nodes[node]["key"]) == key:
                    return (node, False)
                nxt = nodes[node]["next"]
                if _is_null_qword(nxt):
                    break
                if _u64(nodes[nxt]["key"]) % state["bucket_count"] != bkt:
                    break
                node = nxt
    else:
        node = state["head"]
        while not _is_null_qword(node):
            if _u64(nodes[node]["key"]) == key:
                return (node, False)
            node = nodes[node]["next"]
        bkt = key % state["bucket_count"]
    # Preflight the rehash policy on a probe dict before the new
    # node is allocated: a factor whose growth arithmetic refuses
    # (non-finite quotient/product, target past the prime prefix)
    # otherwise left an orphan node allocated, alloc_next moved
    # and the element count unincremented. The real need_rehash
    # below then runs deterministically on the same inputs, so
    # allocation order (node, then bucket array) is unchanged.
    try:
        need_rehash({"max_load_factor": state["max_load_factor"],
                     "next_resize": state["next_resize"]},
                    state["bucket_count"],
                    state["element_count"], 1)
    except ValueError:
        state["element_count"], state["bucket_count"] = stored_counts
        raise
    # Insert path: allocate and populate the node first.
    new_node = _alloc(state, 0x10)
    nodes[new_node] = {"next": None, "key": key}
    saved_state = state["next_resize"]
    grow, new_count = need_rehash(
        state, state["bucket_count"], state["element_count"], 1)
    if grow:
        _rehash(state, new_count, saved_state)
        bkt = key % state["bucket_count"]
    slot = state["buckets"][bkt]
    if not _is_null_qword(slot):
        nodes[new_node]["next"] = _slot_next(state, slot)
        _set_slot_next(state, slot, new_node)
    else:
        old_head = state["head"]
        state["head"] = new_node
        nodes[new_node]["next"] = None if _is_null_qword(old_head) else old_head
        if not _is_null_qword(old_head):
            old_bkt = _u64(nodes[old_head]["key"]) % state["bucket_count"]
            state["buckets"][old_bkt] = new_node
        state["buckets"][bkt] = BB
    # The element count is the qword at +0x18: its increment is a
    # plain 64-bit add, so a count of 2**64 - 1 wraps to 0 instead
    # of being stored past the field width (as _alloc already
    # wraps alloc_next).
    state["element_count"] = (element_count + 1) & MASK64
    return (new_node, True)
