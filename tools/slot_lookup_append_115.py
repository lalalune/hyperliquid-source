"""Node #115 slot lookup with accumulator apply and group append.

Maps RE-001 windows 0x5f45cf0 (365 bytes), 0x5f6b620 (64 bytes) and
0x5f78060 (95 bytes) from the digest-verified node #115 binary
(work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Lookup signature, in native argument order:

  lookup(slot_array, accumulator, element, index)

  slot_array   base of the slot array; slot = base + 112 * index, where
               index is the int32 argument sign-extended to 64 bits.
  accumulator  object carrying the +0xfb0/+0xfb8/+0xfc0 totals and the
               +0xa98 group array (24-byte entries, as in the
               element-rate pass of 0x5f6b660).
  element      record carrying the key at +0x8, +0x80, +0x88, +0xb0
               and the flag byte at +0xb5.
  index        int32 group/slot index.

Key rule: key = element+0x8 & 0x3fffffffffffffff. The mask is applied
once, up front, and every comparison in every stage uses the masked
key. The slot's mode flags decide which structure each stage reads;
the fields the lookup never reads (slot +0x20/+0x28/+0x30, and
+0x58..+0x70 past the last field) are unknown and not claimed.

Decision tree, stated literally:

  Stage 1/2 (selected by slot+0x18):
    - If slot+0x18 == 0: walk the chain headed at slot+0x10. Each
      node compares its +0x8 key with the masked key and links via
      its +0x0 qword. A key match runs the leaf. Exhausting the
      chain falls through to stage 3/list below.
    - If slot+0x18 != 0: bucket = masked key % slot+0x8 (count); the
      bucket entry is slot+0x0 (table)[bucket]. A null bucket entry
      falls through to stage 3/list. Otherwise walk the record
      chain: the first record's key is compared directly; each later
      record's key must first re-hash to the same bucket (key %
      count == bucket) or the walk falls through to stage 3/list,
      and a key match runs the leaf. (The wrapper's first qword is
      re-checked nonzero at 0x5f45da4 before the leaf tail-jump;
      in every reachable state it is the record just dereferenced,
      so a stage-2 key match always reaches the leaf.)

  Stage 3/list (selected by slot+0x50; reached on any stage 1/2 miss):
    - If slot+0x50 != 0: bucket = masked key % slot+0x40 (count);
      the bucket entry is slot+0x38 (table)[bucket]. A null bucket
      entry runs the append. Otherwise walk the record chain: the
      first record's key is compared directly; each later record's
      key must first re-hash to the same bucket or the walk runs
      the append, and a key match runs the owner test.
    - If slot+0x50 == 0: walk the list headed at slot+0x48. Each
      node compares its +0x8 key with the masked key and links via
      its +0x0 qword. A key match runs the owner test. Exhausting
      the list runs the append.
    - Owner test: if the matched record's +0x10 pointer is the
      element itself, run the append; otherwise run the leaf.

  Leaf (0x5f6b620, accumulator apply):
    - If element+0xb5 == 0, return without touching the accumulator.
    - Otherwise, all arithmetic wrapping at 64 bits:
        acc+0xfb0 = acc+0xfb0 + element+0x88 - element+0x80
        acc+0xfb8 = acc+0xfb8 - element+0x88
        acc+0xfc0 = acc+0xfc0 - 1

  Append (0x5f78060, group append):
    - group = accumulator+0xa98 entries [index] (24 bytes; +0x8 is
      the cursor, +0x10 the capacity end; +0x0 is never read here).
    - If cursor != capacity end: store the element at the cursor,
      advance the cursor by 8, and increment the dword at
      element+0xb0 by 1 (addl at 0x5f78098, wrapping at 32 bits).
    - If cursor == capacity end: call the grow helper at 0x5d9ee20
      with (group entry, cursor, pointer to a slot holding the
      element) -- the callee is NOT modelled here, only its call
      site and arguments are recorded -- then increment
      the dword at element+0xb0 by 1 (addl at 0x5f780b2). The model
      extends the capacity by the minimal amount that fits the
      append; the native grow amount
      is unknown and not claimed, so tests assert the appended
      items and the +0xb0 increment on the grow path, never the
      exact post-grow capacity.

A null table entry with a nonzero count, a zero count in a hash
stage, a negative or out-of-range index, or a missing field are
model guard errors, not native behaviors: the native code divides,
dereferences or reads those locations without a check.
"""

from decimal import Decimal
from fractions import Fraction

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
KEY_MASK = 0x3FFFFFFFFFFFFFFF
SLOT_STRIDE = 112


class SlotLookupError(ValueError):
    """Guard error for inputs the native code would read, divide or
    dereference unchecked, plus the native divide-by-zero traps."""


def _u64(value):
    if type(value) is not int:
        raise SlotLookupError("qword field must be an integer")
    return value & MASK64


def _u32(value):
    if type(value) is not int:
        raise SlotLookupError("dword field must be an integer")
    return value & MASK32


def _byte(value):
    if type(value) is not int:
        raise SlotLookupError("byte field must be an integer")
    return value & 0xFF


def _signed32(value):
    if type(value) is not int:
        raise SlotLookupError("index must be an integer")
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def make_element(key=0, lo=0, hi=0, ref=0, flag=0):
    """Build an element dict in the layout above.

    key is the raw +0x8 value (masked by the lookup itself); lo/hi
    are +0x80/+0x88; ref is the +0xb0 dword; flag is the +0xb5 byte.
    """
    return {
        "key": _u64(key),
        "lo": _u64(lo),
        "hi": _u64(hi),
        "ref": _u32(ref),
        "flag": _byte(flag),
    }


def _maker_list(value, name):
    # Makers build the documented plain lists: converting a
    # tuple/str/dict spelling here would launder it past the
    # exact-list checks in the lookup itself.
    if value is None:
        return []
    if type(value) is not list:
        raise SlotLookupError("%s must be an exact list" % name)
    return list(value)


def _maker_table(value, name):
    if value is None:
        return {}
    if type(value) is not dict:
        raise SlotLookupError("%s must be an exact dict" % name)
    out = {}
    for bucket, chain in value.items():
        if type(chain) is not list:
            raise SlotLookupError("%s chain must be an exact list" % name)
        out[bucket] = list(chain)
    return out


def make_slot(mode1=0, chain1=None, table1=None, count1=0,
              mode2=0, table2=None, count2=0, list2=None):
    """Build a slot dict in the layout above.

    chain1: list of keys (stage-1 chain, walk order).
    table1: dict bucket -> list of record keys (stage-2 chain), or
        None for a bucket entry to mean the null bucket entry.
    table2: dict bucket -> list of records {"key", "owner"}.
    list2: list of records {"key", "owner"} (secondary list).
    A record's "owner" is the element dict itself (identity compared
    with `is`) or any other object for a different owner.
    """
    return {
        "mode1": _u64(mode1),
        "chain1": _maker_list(chain1, "chain1"),
        "table1": _maker_table(table1, "table1"),
        "count1": _u64(count1),
        "mode2": _u64(mode2),
        "table2": _maker_table(table2, "table2"),
        "count2": _u64(count2),
        "list2": _maker_list(list2, "list2"),
    }


def make_group(items=None, cap=None):
    """Build a group: items are the element dicts already stored, in
    cursor order; cap is the capacity end (number of element slots).
    """
    items = _maker_list(items, "group items")
    if cap is not None and type(cap) is not int:
        raise SlotLookupError("group capacity must be an integer")
    return {"items": items, "cap": len(items) if cap is None else cap}


def make_accumulator(groups=None):
    """Build an accumulator dict (fb0/fb8/fc0 totals + groups)."""
    return {
        "fb0": 0,
        "fb8": 0,
        "fc0": 0,
        "groups": _maker_list(groups, "groups"),
    }


def _need(mapping, field):
    # Slot, element, accumulator, group and record values are
    # the documented plain dicts: a list or string record
    # crashes raw on its field read, a dict subclass spells the
    # fields it yields and can swallow the leaf/append stores,
    # and a missing field keeps its guard error.
    if type(mapping) is not dict:
        raise SlotLookupError("record must be an exact dict: %s" % field)
    # A str-subclass key hashes and compares equal to the field
    # it spells, so a bare membership read would take the value
    # filed under a spelling that is not the documented plain
    # field name. Only a key aliasing the read field is refused;
    # unrelated subclass keys stay unread.
    for key in mapping:
        if type(key) is not str and isinstance(key, str) and \
                str.__eq__(key, field):
            raise SlotLookupError(
                "field key is not a plain str: %s" % field)
    if field not in mapping:
        raise SlotLookupError("missing field: %s" % field)
    return mapping[field]


def _exact_list(value, name):
    # Slot arrays, chains, record lists, group lists and item
    # lists are the documented plain lists: a dict aliases one
    # by key/index, a tuple aliases the list shape, a string
    # yields its characters, and a list subclass spells the
    # entries it yields (or swallows the append store).
    if type(value) is not list:
        raise SlotLookupError("%s must be an exact list" % name)
    return value


def _exact_table(value, name):
    if type(value) is not dict:
        raise SlotLookupError("%s must be an exact dict" % name)
    return value


def _leaf(acc, element):
    """The 0x5f6b620 accumulator apply; returns "leaf"."""
    if _byte(_need(element, "flag")) == 0:
        return "leaf"
    hi = _u64(_need(element, "hi"))
    lo = _u64(_need(element, "lo"))
    fb0 = _u64(_need(acc, "fb0"))
    fb8 = _u64(_need(acc, "fb8"))
    fc0 = _u64(_need(acc, "fc0"))
    acc["fb0"] = (fb0 + hi - lo) & MASK64
    acc["fb8"] = (fb8 - hi) & MASK64
    acc["fc0"] = (fc0 - 1) & MASK64
    return "leaf"


def _append(acc, element, index):
    """The 0x5f78060 group append; returns "append"."""
    groups = _exact_list(_need(acc, "groups"), "groups")
    if index >= len(groups):
        raise SlotLookupError("fewer supplied groups than index")
    group = groups[index]
    items = _exact_list(_need(group, "items"), "group items")
    cap = _need(group, "cap")
    if type(cap) is not int:
        raise SlotLookupError("group capacity must be an integer")
    ref = _u32(_need(element, "ref"))
    if len(items) > cap:
        # A negative capacity puts even an empty group's cursor
        # past its capacity end; it is not a growable group.
        raise SlotLookupError("group cursor past capacity end")
    if len(items) < cap:
        items.append(element)
    else:
        # Grow path: the native helper at 0x5d9ee20 is not modelled;
        # extend capacity by the minimal fitting amount (see module
        # docstring) and append.
        group["cap"] = len(items) + 1
        items.append(element)
    # addl $0x1,0xb0(%rbx) at 0x5f78098/0x5f780b2: a dword count.
    element["ref"] = (ref + 1) & MASK32
    return "append"


def _bucket_chain(table, bucket, name):
    """The chain stored under the exact integer bucket index.

    Bucket indices are plain integers (key % count): a float,
    bool or int-subclass key hashes and compares equal to the
    bucket it aliases, so a bare dict lookup would walk a
    chain filed under a spelling that is not a bucket index.
    Only a key aliasing the reached bucket is refused; keys
    for other buckets stay unread, and a missing exact key
    keeps its null-bucket-entry meaning.
    """
    found = None
    for key, chain in table.items():
        if type(key) is int:
            if key == bucket:
                found = chain
            continue
        # Only builtin numeric spellings can alias a bucket;
        # compare through the base type so a subclass __eq__
        # (or an arbitrary key's __hash__/__eq__) is never
        # invoked -- it could mutate the accumulator/element
        # before the guard error, or raise raw.  Any other
        # key is not a bucket index and stays unread.
        if isinstance(key, int):
            alias = int.__eq__(key, bucket)
        elif isinstance(key, float):
            alias = float.__eq__(key, bucket)
        elif isinstance(key, complex):
            alias = complex.__eq__(key, bucket)
        elif isinstance(key, Decimal):
            alias = Decimal.__eq__(key, bucket)
        elif isinstance(key, Fraction):
            alias = Fraction.__eq__(key, bucket)
        else:
            continue
        if alias:
            raise SlotLookupError(
                "%s bucket key is not an exact integer" % name)
    return found


def _owner_test(acc, element, index, record):
    """Stage-3/list owner test: same element -> append, else leaf."""
    # The owner pointer at record +0x10 is a required field:
    # reading it through .get spelled a record that was never
    # handed an owner as a different-owner leaf instead of
    # the missing-field guard error every other field gets.
    if _need(record, "owner") is element:
        return _append(acc, element, index)
    return _leaf(acc, element)


def _stage3_or_list(slots, acc, element, index, key):
    """Stage 3/list resolution; returns "leaf" or "append"."""
    slot = slots[index]
    mode2 = _u64(_need(slot, "mode2"))
    if mode2 != 0:
        count2 = _u64(_need(slot, "count2"))
        if count2 == 0:
            raise SlotLookupError(
                "native divide-by-zero: stage-3 count is zero")
        bucket = key % count2
        table2 = _exact_table(_need(slot, "table2"), "table2")
        chain = _bucket_chain(table2, bucket, "table2")
        if chain is None:
            return _append(acc, element, index)
        _exact_list(chain, "stage-3 bucket chain")
        if not chain:
            raise SlotLookupError(
                "stage-3 bucket entry non-null but chain empty")
        if _u64(_need(chain[0], "key")) == key:
            return _owner_test(acc, element, index, chain[0])
        for record in chain[1:]:
            rkey = _u64(_need(record, "key"))
            if rkey % count2 != bucket:
                return _append(acc, element, index)
            if rkey == key:
                return _owner_test(acc, element, index, record)
        return _append(acc, element, index)
    for record in _exact_list(_need(slot, "list2"), "list2"):
        if _u64(_need(record, "key")) == key:
            return _owner_test(acc, element, index, record)
    return _append(acc, element, index)


def slot_lookup(slots, acc, element, index):
    """Run the lookup; returns "leaf" or "append" (which terminal ran).

    slots is the slot-array list; acc and element are dicts in the
    layouts above; index is the int32 index argument.
    """
    index = _signed32(index)
    _exact_list(slots, "slot array")
    if index < 0 or index >= len(slots):
        raise SlotLookupError("index out of range: %d" % index)
    slot = slots[index]
    key = _u64(_need(element, "key")) & KEY_MASK
    mode1 = _u64(_need(slot, "mode1"))
    if mode1 == 0:
        for ckey in _exact_list(_need(slot, "chain1"), "chain1"):
            if _u64(ckey) == key:
                return _leaf(acc, element)
        return _stage3_or_list(slots, acc, element, index, key)
    count1 = _u64(_need(slot, "count1"))
    if count1 == 0:
        raise SlotLookupError("native divide-by-zero: stage-2 count is zero")
    bucket = key % count1
    table1 = _exact_table(_need(slot, "table1"), "table1")
    chain = _bucket_chain(table1, bucket, "table1")
    if chain is None:
        return _stage3_or_list(slots, acc, element, index, key)
    _exact_list(chain, "stage-2 bucket chain")
    if not chain:
        raise SlotLookupError("stage-2 bucket entry non-null but chain empty")
    if _u64(chain[0]) == key:
        return _leaf(acc, element)
    for ckey in chain[1:]:
        ckey = _u64(ckey)
        if ckey % count1 != bucket:
            return _stage3_or_list(slots, acc, element, index, key)
        if ckey == key:
            return _leaf(acc, element)
    return _stage3_or_list(slots, acc, element, index, key)
