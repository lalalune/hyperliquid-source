"""Python model of node #115's distinct-key sum 0x5f90da0.

Implements the semantics pinned by
research/work-items/RE-001-distinct-key-sum-115. The walk is reached
only through getter 0x5eeb3a0 and stub 0x5d8c9c0 (mapped by #2298) and
computes, over the +0x1028 chain starting at head, the sum of
``[F + 0x10] + 62`` for the first occurrence of each key, where each
16-byte entry in a node's [+0xb18, +0xb20) range holds an object
pointer E, F = [E], and the key is [F]. A key seen in any earlier
entry of any earlier node contributes nothing when it recurs.

State shapes (all plain dicts, no binary layout):

- ``nodes`` maps a node id to ``{"next": node_id, "entries": [entry]}``,
  mirroring the qword at node + 0x1028 and the entry range at node +
  0xb18 / node + 0xb20. The head itself is a node in this map; the
  walk starts at ``nodes[head]["next"]`` and stops when it returns to
  head, so a self-loop head (``next`` == head) yields 0.
- An entry is ``{"obj": obj_id}`` mirroring the pointer at entry + 0x0.
  An entry may also carry an ``"ignored"`` value mirroring the second
  qword at entry + 0x8; the model never reads it, matching the binary.
- ``objects`` maps an object id to ``{"key": int, "field10": int}``,
  mirroring the qwords at F + 0x0 (the key) and F + 0x10 (the summed
  field). The leaf 0x5dd3570 returns ``field10 + 62``.

Model-side notes (not binary behavior, stated explicitly): the binary
has no null checks and would fault on a dangling pointer; a missing
node, entry object, or field raises KeyError, mirroring a fault, and
so does a null head, next, or entry-object pointer the walk actually
dereferences (``None``, ``0``, or a wide zero such as 2**64) -- a
record filed under the null address in ``nodes``/``objects`` is not a
node or object the binary could read. A
key or field value is read at unsigned 64-bit width, mirroring
that the binary fields are exactly that wide: bits above bit 63 are
not in the object, so a key of 2**64 is the stored key 0 and a
field10 of -1 is the stored qword 2**64 - 1. A key or field that
is not an exact int (float, bool, str, or an int subclass whose
arithmetic could spell a different qword) still raises ValueError.
A chain that never returns to head loops forever in the binary; the
model raises ValueError instead, as a model-only guard. The local
set's insert helper 0x5f90bb0 is modelled only as insert-if-absent:
the walk calls it only after its own membership test failed, so its
rehash internals cannot change the total. Only records the walk
actually reaches are read: node/object records filed at addresses
the +0x1028 chain and its entry ranges never touch stay unread, so
colliding or malformed spellings among those unreachable records
cannot refuse a walk that returns to the head without them. Two
spellings of a reached address still collide.
"""

MASK64 = (1 << 64) - 1
LEAF_ADDEND = 62

MASK64 = (1 << 64) - 1


def _ptr(value, name="pointer"):
    # Pointer slots are qwords: an integer spelling reads masked
    # (a wide zero is null); opaque tokens pass through unchanged.
    if isinstance(value, bool):
        raise ValueError("%s is not a pointer value: %r" % (name, value))
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    return value


def _lookup(mapping, target, name):
    """Resolve one record the walk actually reaches.

    Only the reached address is resolved: records at addresses the
    walk never touches stay unread, so two unreachable spellings of
    one address (or a malformed unreachable key) cannot refuse the
    walk. Two spellings of the reached address itself still
    collide, as before.
    """
    matches = []
    for key, value in mapping.items():
        try:
            masked = _ptr(key, name)
        except ValueError:
            if key == target:
                raise
            continue
        if masked == target:
            matches.append(value)
    if len(matches) > 1:
        raise ValueError("%s keys collide at %r" % (name, target))
    if not matches:
        raise KeyError(target)
    return matches[0]



def _u64(value):
    if type(value) is not int:
        # Exact int only: an int subclass could spell a different
        # qword through __and__ than its face value when masked
        # below, so the seen-set key / summed field would not be
        # the value the caller wrote.
        raise ValueError("field value %r is not an integer qword" % (value,))
    # The key at F + 0x0 and the field at F + 0x10 are qwords: read
    # them at 64-bit width instead of rejecting a representation
    # whose bits above bit 63 the binary never sees.
    return value & MASK64


def value_of(obj):
    """Value leaf 0x5dd3570: [F + 0x10] + 62, 64-bit wrapping."""
    return (_u64(obj["field10"]) + LEAF_ADDEND) & MASK64


def distinct_key_sum(head, nodes, objects):
    """Walk 0x5f90da0: distinct-key sum over the +0x1028 chain.

    ``head`` is a node id in ``nodes``. Returns the total, or 0 for a
    self-loop head.
    """
    head = _ptr(head, "head")
    if head is None:
        # The walk reads [head + 0x1028] first; there is no null
        # guard, so a null head faults instead of naming a record
        # filed under the null address.
        raise KeyError("null head pointer")
    seen = set()
    total = 0
    node = _ptr(_lookup(nodes, head, "node address")["next"], "next")
    visited = set()
    while node != head:
        if node is None:
            # Only returning to head ends the walk; a null next is
            # dereferenced for its entry range, not a terminator.
            raise KeyError("null next pointer")
        if node in visited:
            raise ValueError("chain does not return to head")
        visited.add(node)
        record = _lookup(nodes, node, "node address")
        for entry in record["entries"]:
            obj_id = _ptr(entry["obj"], "entry object")
            if obj_id is None:
                # F = [E] is read before the key test, so a null
                # entry object faults even if its key would repeat.
                raise KeyError("null entry object pointer")
            obj = _lookup(objects, obj_id, "object address")
            key = _u64(obj["key"])
            if key in seen:
                continue
            seen.add(key)
            total = (total + value_of(obj)) & MASK64
        node = _ptr(record["next"], "next")
    return total
