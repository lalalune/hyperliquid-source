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


def transfer(subtract_target, collection, payload, aggregate):
    """Transfer one payload; return True when the transfer happened.

    Decrements the payload refcount; a still-positive result returns
    at once with no other effect. Otherwise appends the payload to the
    collection (inline while count <= 7, overflow vector above that)
    and subtracts ``aggregate(payload)`` from the subtraction target.
    """
    refcount = (_exact_int(payload["refcount"], "refcount") - 1) & MASK32
    if 0 < refcount < (1 << 31):  # signed-positive dword: jle not taken
        payload["refcount"] = refcount
        return False
    # Transfer arm only: count, the subtraction target and the
    # aggregate return are unread on the still-positive arm above.
    # Read them all before any store/append so a malformed value
    # cannot leave a half-transferred payload behind.
    count = _exact_int(collection["count"], "count") & MASK64
    # The append target and the subtraction target are the
    # documented plain lists: validate both shapes before
    # the aggregate call and before any store, so a str /
    # tuple / dict spelling cannot leave a half-transferred
    # payload (refcount and count already written, append
    # or target store failing) behind.
    append_target = (collection["vector"]
                     if count > INLINE_CAPACITY
                     else collection["inline"])
    if type(append_target) is not list:
        raise ValueError("collection append target must be a "
                         "plain list")
    if type(subtract_target) is not list \
            or len(subtract_target) != 1:
        raise ValueError("subtract target must be a "
                         "one-element plain list")
    target = _exact_int(subtract_target[0], "subtract target")
    amount = _exact_int(aggregate(payload), "aggregate return")
    payload["refcount"] = refcount
    collection["count"] = count
    append_target.append(payload)
    if count <= INLINE_CAPACITY:
        collection["count"] = count + 1
    subtract_target[0] = (target - amount) & MASK64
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
    if _exact_int(obj["size"], "size") != len(obj["list2"]):
        raise ValueError("size field disagrees with list length")
    popped = 0
    while _exact_int(predicate(obj, predicate_arg),
                     "predicate return") & 0xFF:
        if not obj["list2"]:
            break
        payload = obj["list2"].pop()
        obj["size"] -= 1
        popped = 1
        transfer(subtract_target, collection, payload, aggregate)
    return popped
