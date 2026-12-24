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
rehash internals cannot change the total.
"""

import numbers

MASK64 = (1 << 64) - 1
LEAF_ADDEND = 62

MASK64 = (1 << 64) - 1


def _ptr(value, name="pointer"):
    # Pointer slots are qwords: an integer spelling reads masked
    # (a wide zero is null); opaque tokens pass through unchanged.
    # A float, Decimal, Fraction, complex or int-subclass spelling
    # is not an opaque token: it hashes and compares equal to the
    # integer address it aliases (1.0, Decimal(1), Fraction(1),
    # 1+0j and an int subclass of 1 all spell node 1), and a zero
    # spelling is not None, so the walk would dereference a record
    # filed under the null spelling instead of faulting.
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    if isinstance(value, numbers.Number):
        raise ValueError("%s is not a pointer value" % name)
    return value


def _exact_record(value, name):
    # Node, entry, and object records are the plain dicts of the
    # documented state shapes. A list or string record crashes raw
    # on its first field read and a dict subclass spells its
    # reads; a missing field keeps its KeyError, mirroring a
    # fault on a record the model was not handed.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _canon(token):
    # Canonical form of a _ptr'd token: exact int/str/bytes tokens
    # compare by value, every other token by identity only. No
    # equality is ever called on an opaque token, so a permissive
    # __eq__ cannot alias a record it never named -- the
    # hash-before-equality barrier, taken to identity.
    if type(token) is int:
        return ("int", token)
    if type(token) is str:
        return ("str", token)
    if type(token) is bytes:
        return ("bytes", token)
    return ("id", id(token))


def _token_eq(a, b):
    return _canon(a) == _canon(b)


def _integral(value):
    # The integer a numeric spelling aliases, or None when it has
    # none (Fraction(1, 2), 1+1j, NaN): such keys stay unread
    # unless the walk itself reaches them through _ptr.
    try:
        whole = int(value)
    except (TypeError, ValueError, OverflowError):
        # int(complex) refuses; only a zero imaginary part aliases.
        if isinstance(value, complex) and value.imag == 0:
            whole = int(value.real)
        else:
            return None
    return whole if value == whole else None


def _lookup(mapping, target, name):
    # Resolve only the reached address: exact int keys match at
    # qword width, exact str/bytes keys by value, opaque keys by
    # identity, and two spellings of the reached address collide.
    # Records at addresses the walk never touches stay unread, so
    # a malformed or colliding unreachable key cannot refuse the
    # walk. A missing reached record keeps its KeyError fault.
    if type(mapping) is not dict:
        raise ValueError("%s map must be an exact dict" % name)
    target = _ptr(target, name)
    # None is a storable (malformed) record value, not a missing
    # marker: using it as the sentinel let a None record hide a
    # second spelling of the reached address, so the collision
    # below never fired and the walk read the second record.
    missing = object()
    found = missing
    for key, value in mapping.items():
        # A bool/float/int-subclass key hashes equal to the
        # integer address it aliases: it refuses only when it
        # spells the reached address, and stays unread otherwise.
        aliasing = False
        if type(key) is int:
            key_canon = ("int", key & MASK64)
        elif isinstance(key, int):
            key_canon = ("int", int(key) & MASK64)
            aliasing = True
        elif isinstance(key, numbers.Number) and _integral(key) is not None:
            # Decimal/Fraction/complex/float integral keys alias the
            # integer address they hash/compare equal to, like the
            # float spelling above them in this guard's history.
            key_canon = ("int", _integral(key) & MASK64)
            aliasing = True
        else:
            key_canon = _canon(key)
        if key_canon != _canon(target):
            continue
        if aliasing:
            raise ValueError("%s is not a pointer value" % name)
        if found is not missing:
            raise ValueError("%s keys collide" % name)
        found = value
    if found is missing:
        raise KeyError(target)
    return found



def _u64(value):
    if type(value) is not int:
        # Exact int only: an int subclass could spell a different
        # qword through __and__ than its face value when masked
        # below, so the seen-set key / summed field would not be
        # the value the caller wrote.
        raise ValueError("field value is not an integer qword")
    # The key at F + 0x0 and the field at F + 0x10 are qwords: read
    # them at 64-bit width instead of rejecting a representation
    # whose bits above bit 63 the binary never sees.
    return value & MASK64

def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript would read the field from a key that is not the
    # field name. Only an exact str key spells the field; a missing
    # one keeps KeyError, and fields on unread arms stay unread.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def _pinned(name, expected):
    # MASK64 is the 64-bit width every pointer, key, field and running
    # total is read at, and LEAF_ADDEND the +62 the value leaf 0x5dd3570
    # adds: rebound or deleted, keys that differ only above the rebound
    # width merged into one distinct key, the total wrapped at the wrong
    # width, or every leaf summed a different addend than the binary.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('MASK64', 0xffffffffffffffff)
    _pinned('LEAF_ADDEND', 0x3e)

def value_of(obj):
    """Value leaf 0x5dd3570: [F + 0x10] + 62, 64-bit wrapping."""
    _pinned_constants()
    _exact_record(obj, "object")
    return (_u64(_field(obj, "field10")) + LEAF_ADDEND) & MASK64


def distinct_key_sum(head, nodes, objects):
    """Walk 0x5f90da0: distinct-key sum over the +0x1028 chain.

    ``head`` is a node id in ``nodes``. Returns the total, or 0 for a
    self-loop head.
    """
    _pinned_constants()
    if type(nodes) is not dict:
        raise ValueError("node address map must be an exact dict")
    if type(objects) is not dict:
        raise ValueError("object address map must be an exact dict")
    head = _ptr(head, "head")
    if head is None:
        # The walk reads [head + 0x1028] first; there is no null
        # guard, so a null head faults instead of naming a record
        # filed under the null address.
        raise KeyError("null head pointer")
    seen = set()
    total = 0
    node = _ptr(_field(_exact_record(
        _lookup(nodes, head, "node address"), "node"), "next"), "next")
    visited = set()
    while not _token_eq(node, head):
        if node is None:
            # Only returning to head ends the walk; a null next is
            # dereferenced for its entry range, not a terminator.
            raise KeyError("null next pointer")
        if _canon(node) in visited:
            raise ValueError("chain does not return to head")
        visited.add(_canon(node))
        record = _exact_record(
            _lookup(nodes, node, "node address"), "node")
        entries = _field(record, "entries")
        if type(entries) is not list:
            # The entry range is the documented list: a dict range
            # iterates its keys and a string range its characters
            # into the entry read.
            raise ValueError("entries must be an exact list")
        for entry in entries:
            obj_id = _ptr(_field(_exact_record(entry, "entry"), "obj"), "entry object")
            if obj_id is None:
                # F = [E] is read before the key test, so a null
                # entry object faults even if its key would repeat.
                raise KeyError("null entry object pointer")
            obj = _exact_record(
                _lookup(objects, obj_id, "object address"), "object")
            key = _u64(_field(obj, "key"))
            if key in seen:
                continue
            seen.add(key)
            total = (total + value_of(obj)) & MASK64
        node = _ptr(_field(record, "next"), "next")
    return total
