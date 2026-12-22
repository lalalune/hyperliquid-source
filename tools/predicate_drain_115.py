"""Python model of node #115's predicate-gated drain 0x5f14000 and its
transfer callee 0x5f13e00.

Implements the semantics pinned by
research/work-items/RE-001-predicate-drain-115. The predicate
(0x5f13240, mapped by #2182), the aggregate (0x5f0e2d0, mapped by
#2046) and the vector-grow step (0x5d90f50, by contract) are taken as
injected callables rather than re-implemented, because they are
mapped elsewhere or not read here.

State shapes (all plain dicts/lists, no binary layout):

- An object is ``{"list2": [...], "size": int}``: ``list2`` holds the
  payloads of the second list in first-to-last order, and ``size``
  mirrors the binary's [object + 0x28] field.
- A collection is ``{"count": int, "inline": [...], "vector": [...]}``:
  ``count`` mirrors [collection], ``inline`` the buffer reached
  through collection + 0x48, ``vector`` the overflow vector at
  collection + 0x50.
- A payload is ``{"refcount": int}`` mirroring payload + 0x70.
- The subtraction target ``*[object + 0x48]`` is a one-element list
  holding the current value.

Model-side guards (not binary behavior, stated explicitly): the
binary has no consistency check between the size field and the list,
and it would fault on a dangling pointer. ``drain`` raises ValueError
when the size field disagrees with the list length so the Python model
always stays consistent; tests pin the guard.

Native widths (packet excerpts): the payload refcount at +0x70 is a
dword decremented in eax and tested signed (``mov 0x70(%rdx),%eax`` /
``sub $1,%eax`` / ``mov %eax,0x70(%rdx)`` / ``test %eax,%eax`` /
``jle`` at 0x5f13e0a..0x5f13e1a), so 0x1_00000001 decrements to 0 and
transfers while 0x80000000 decrements to the signed-positive
0x7fffffff and does not. The collection count is a qword compared
unsigned against 7 (``mov (%rsi),%rax`` / ``cmp $7,%rax`` / ``ja`` at
0x5f13e28..0x5f13e35), the subtraction target is a qword
(``sub %rdx,(%rax)`` at 0x5f13e55), and the predicate result is
tested as one byte (``test %al,%al`` at 0x5f14078), so a predicate
returning 0x100 stops the drain.
"""

INLINE_CAPACITY = 7  # inline path while count <= 7 (indices 0..7)
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _require(mapping, field):
    # A str-subclass key hash/eq-matches the documented field name,
    # so ``field in mapping`` plus subscript would read the field
    # from a key that is not the field name. Only an exact str key
    # spells the field; a missing one keeps its ValueError, and
    # fields on unread arms stay unread.
    if not any(type(key) is str and key == field for key in mapping):
        raise ValueError("missing field %r" % field)
    return mapping[field]

def _check_store_key(record, name):
    # A pre-existing respelled key would keep the store under that
    # spelling (the exact-key store lands in the same slot),
    # including when a callback respells it while it runs.
    if any(key == name and type(key) is not str for key in record):
        raise ValueError("%s key is not an exact str" % name)



def _exact_dict(value, name):
    # Objects, collections and payloads are plain dicts: a dict
    # subclass can spell fields through its own __getitem__, and
    # a non-dict crashes the field reads with a raw TypeError.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _exact_list(value, name):
    # The second list, the inline/vector buffers and the
    # subtraction target are plain lists: a tuple has no
    # pop/append/store, a str would be walked character-wise,
    # and a list subclass can spell its contents per read.
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % name)
    return value


def _callable(value, name):
    if not callable(value):
        raise ValueError("%s is not callable" % name)
    return value


def _transfer_arm_reads(subtract_target, collection, payload, aggregate,
                        refcount):
    """Read and validate the transfer arm; return its operands.

    Transfer arm only: count, the subtraction target, the
    destination buffer and the aggregate return are unread on
    the still-positive arm. Read them all before any
    store/append (or, in drain, before the pop) so a malformed
    value cannot leave a half-transferred payload behind.
    """
    collection = _exact_dict(collection, "collection")
    count = _exact_int(_require(collection, "count"), "count") & MASK64
    subtract_target = _exact_list(subtract_target, "subtract target")
    if not subtract_target:
        raise ValueError("subtract target must hold a value")
    target = _exact_int(subtract_target[0], "subtract target")
    dest_name = "vector" if count > INLINE_CAPACITY else "inline"
    dest = _exact_list(_require(collection, dest_name), dest_name)
    _callable(aggregate, "aggregate")
    dest_len = len(dest)
    target_len = len(subtract_target)
    amount = _exact_int(aggregate(payload), "aggregate return")
    # The aggregate is a callback: only respelled store keys were
    # rechecked after it ran, so an aggregate that cleared the
    # subtraction target crashed raw (IndexError) after the
    # refcount/count/append stores had already landed, one that
    # rebound the destination buffer left the payload appended
    # to a list the collection no longer holds, and one that
    # rewrote the target/count/refcount was silently overwritten
    # from the stale reads. Refuse any such mutation before a
    # store/append (or, in drain, the pop) lands.
    if (_exact_int(_require(collection, "count"), "count") & MASK64
            != count
            or _require(collection, dest_name) is not dest
            or len(dest) != dest_len
            or len(subtract_target) != target_len
            or _exact_int(subtract_target[0], "subtract target")
            != target
            or (_exact_int(_require(payload, "refcount"), "refcount")
                - 1) & MASK32 != refcount):
        raise ValueError("aggregate mutated the transfer operands")
    return count, target, dest, amount


def _apply_transfer(subtract_target, collection, payload, refcount,
                    count, target, dest, amount):
    # The aggregate ran before this point and may have respelled
    # either store key; refuse before any store/append lands.
    _check_store_key(payload, "refcount")
    _check_store_key(collection, "count")
    payload["refcount"] = refcount
    collection["count"] = count
    dest.append(payload)
    if count <= INLINE_CAPACITY:
        collection["count"] = count + 1
    subtract_target[0] = (target - amount) & MASK64


def transfer(subtract_target, collection, payload, aggregate):
    """Transfer one payload; return True when the transfer happened.

    Decrements the payload refcount; a still-positive result returns
    at once with no other effect. Otherwise appends the payload to the
    collection (inline while count <= 7, overflow vector above that)
    and subtracts ``aggregate(payload)`` from the subtraction target.
    """
    payload = _exact_dict(payload, "payload")
    refcount = (_exact_int(_require(payload, "refcount"), "refcount") - 1) & MASK32
    if 0 < refcount < (1 << 31):  # signed-positive dword: jle not taken
        payload["refcount"] = refcount
        return False
    count, target, dest, amount = _transfer_arm_reads(
        subtract_target, collection, payload, aggregate, refcount)
    _apply_transfer(subtract_target, collection, payload, refcount,
                    count, target, dest, amount)
    return True


def drain(obj, collection, subtract_target, predicate_arg, predicate,
          aggregate):
    """Pop-back drain loop; return 1 if anything was popped, else 0.

    While ``predicate(obj, predicate_arg)`` stays true and the second
    list is non-empty, pops the LAST node, decrements the size field,
    and transfers its payload. The binary deletes each popped node
    (0x18 bytes) after unhooking it; the model drops it from the list,
    which is the same observable effect.
    """
    obj = _exact_dict(obj, "object")
    list2 = _exact_list(_require(obj, "list2"), "list2")
    if _exact_int(_require(obj, "size"), "size") != len(list2):
        raise ValueError("size field disagrees with list length")
    _callable(predicate, "predicate")
    popped = 0
    while _exact_int(predicate(obj, predicate_arg),
                     "predicate return") & 0xFF:
        # The predicate receives the object, so re-read the
        # list and size it may have rewritten before popping:
        # the size guard must hold at every pop, not just entry.
        list2 = _exact_list(_require(obj, "list2"), "list2")
        size = _exact_int(_require(obj, "size"), "size")
        if size != len(list2):
            raise ValueError("size field disagrees with list length")
        if not list2:
            break
        payload = _exact_dict(list2[-1], "payload")
        refcount = (_exact_int(_require(payload, "refcount"),
                               "refcount") - 1) & MASK32
        if 0 < refcount < (1 << 31):
            # Still-positive arm: pop and decrement only; the
            # collection, target and aggregate stay unread.
            list2.pop()
            obj["size"] = size - 1
            popped = 1
            payload["refcount"] = refcount
            continue
        # Validate the whole transfer arm (aggregate return
        # included) before the pop, so a refused transfer
        # cannot leave the payload popped and the size
        # decremented behind it.
        count, target, dest, amount = _transfer_arm_reads(
            subtract_target, collection, payload, aggregate, refcount)
        # The aggregate may also have rewritten the object it
        # was not handed (through a closure): emptying list2
        # crashed the pop raw with IndexError, and swapping the
        # last payload popped a node nobody transferred. The
        # list/size/payload the pop acts on must be the ones
        # validated above, exactly as after the predicate.
        if (_exact_list(_require(obj, "list2"), "list2") is not list2
                or _exact_int(_require(obj, "size"), "size") != size
                or len(list2) != size
                or not list2 or list2[-1] is not payload):
            raise ValueError("aggregate mutated the drained object")
        # The aggregate may have respelled a store key while it
        # ran; refuse before the pop so nothing is half-drained.
        _check_store_key(obj, "size")
        _check_store_key(payload, "refcount")
        _check_store_key(collection, "count")
        list2.pop()
        obj["size"] = size - 1
        popped = 1
        _apply_transfer(subtract_target, collection, payload, refcount,
                        count, target, dest, amount)
    return popped
