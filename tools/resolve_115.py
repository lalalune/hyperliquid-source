"""Python model of node #115's resolve-and-cache wrapper:
the wrapper at 0x5d8cf30 and its zero-id default leaf at
0x5d8ce80.

RE-001 work item: research/work-items/RE-001-resolve-115/.

Wrapper, stated literally. It takes an object in rdi and an id
dword in esi. It loads the subobject (the qword at obj+0x08)
and passes that subobject, not the original object, as rdi to
both callees. When the id dword is zero it calls the leaf at
0x5d8ce80, which returns the qword at subobject+0x118 and
writes nothing. When the id dword is nonzero it calls the
value lookup at 0x5d8ce90 (claimed by open PR #2403, not
re-claimed here); the model takes that callee as a callable
argument returning a value pointer, or 0 on a miss. On either
arm the wrapper stores the resolved value at obj+0x10 and at
obj+0x38 (the same value in both slots, including 0), and
returns 1 exactly when the resolved value is nonzero, else 0.
It writes nothing else and makes no other call.

Representation: an object is a dict with key "sub" (the
subobject dict) and, after a call, keys "slot_0x10" and
"slot_0x38". A subobject is a dict with key "default" (the
+0x118 qword). A missing object field raises ValueError; the
binary would simply read whatever bytes lie at that address,
so a missing field is a modelling gap, not a binary behavior.
The id is masked to its low 32 bits, matching the esi
register: an id whose low dword is zero takes the default
arm. The default qword and the lookup's returned pointer are
likewise read at their low 64 bits before being stored and
tested for zero.

NOT claimed: what the object, its subobject, the ids or the
values denote; the value lookup's internals (see open PR
#2403); the identity of the function-pointer table containing
slot 0x64c9bc8, or which consumer loads that slot; caller
semantics beyond the census in the packet.
"""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _exact_int(value, field):
    """Read ``value`` as an exact integer for ``field``.

    Bool is refused even though it subclasses int: a native
    dword/qword never carries a Python bool, so True/False
    aliasing 1/0 (a False id taking the zero-id default arm, a
    True default/lookup result caching as pointer 1) is a
    modelling gap, refused with ValueError like float/str/None
    instead of crashing in the masks below.
    """
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % (field,))
    return value


def _field(record, name, what):
    # Only an exact str key is the stored field: a str-subclass
    # key hash-equals the documented name, so record[name]
    # spelled the subobject/default from a field nobody stored
    # under that name. A missing exact field keeps ValueError.
    for key in record:
        if type(key) is str and key == name:
            return record[key]
    raise ValueError("missing %s field" % what)


def _check_slot_keys(obj):
    # The wrapper stores at exact slot keys: a pre-existing
    # str-subclass spelling of slot_0x10/slot_0x38 would keep
    # the cached qword under a key nobody stored exactly, so
    # refuse it before any callee and again before the stores
    # (a lookup can respell a slot while it runs).
    for key in obj:
        # Compare by identity of type plus str.__eq__, never the
        # key's own __eq__: tuple membership invoked it, so a
        # str-subclass slot spelling whose __eq__ lies (False)
        # slipped past this guard and kept a duplicate slot key,
        # and an unrelated foreign key whose __eq__ raises
        # crashed the scan instead of being ignored.
        if (type(key) is not str and isinstance(key, str)
                and (str.__eq__(key, "slot_0x10")
                     or str.__eq__(key, "slot_0x38"))):
            raise ValueError("cached slot key must be an exact string")


def default_leaf(subobject):
    """The leaf at 0x5d8ce80: return subobject+0x118."""
    if type(subobject) is not dict:
        raise ValueError("missing subobject +0x118 field")
    return _exact_int(_field(subobject, "default",
                             "subobject +0x118"),
                      "subobject +0x118 default") & MASK64


def resolve(obj, obj_id, value_lookup):
    """The wrapper at 0x5d8cf30: resolve, cache, return bool.

    obj is an object dict, obj_id is the id dword, and
    value_lookup is a callable (subobject, id_dword) -> value
    standing in for the value lookup at 0x5d8ce90.
    Returns 1 when the resolved value is nonzero, else 0, and
    stores the resolved value at obj["slot_0x10"] and
    obj["slot_0x38"].
    """
    # Exact dicts only: a dict subclass can lie through
    # __contains__/__getitem__ about the subobject and drop the
    # slot stores through __setitem__, so the cached slots would
    # not hold the resolved qword the wrapper stores.
    if type(obj) is not dict:
        raise ValueError("missing object +0x08 subobject")
    subobject = _field(obj, "sub", "object +0x08 subobject")
    _check_slot_keys(obj)
    if type(subobject) is not dict:
        raise ValueError("subobject must be an exact dict")
    id_dword = _exact_int(obj_id, "id dword") & MASK32
    if id_dword == 0:
        result = default_leaf(subobject)
    else:
        # The lookup is read only on this arm; on the zero-id arm
        # it stays unread, callable or not.
        if not callable(value_lookup):
            raise ValueError("value lookup must be callable")
        result = _exact_int(
            value_lookup(subobject, id_dword), "value lookup result")
    # The resolved value is a qword pointer: it is stored and
    # tested for zero at 64-bit width on either arm. It is exact
    # on both arms here (default_leaf checks its own field), and
    # refusal precedes either slot write, so a malformed result
    # leaves the cached slots untouched.
    result &= MASK64
    _check_slot_keys(obj)
    obj["slot_0x10"] = result
    obj["slot_0x38"] = result
    return 1 if result != 0 else 0
