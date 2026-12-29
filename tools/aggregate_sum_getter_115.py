"""Python model of node #115's aggregate-sum getter 0x5eeb650, its
forwarding stub 0x5d8c9d0, and the aggregate sum 0x5f6acb0.

Implements the semantics pinned by
research/work-items/RE-001-aggregate-sum-getter-115. The getter takes
(outer, out): it loads the member at [outer + 0x788], calls the stub
with it, stores the stub's return to *out, and returns 1
unconditionally. The stub loads the aggregate object at
[member + 0x30] and tail-jumps to the aggregate, so the aggregate's
return passes through unchanged. The aggregate reads a signed
32-bit group count at [obj + 0x50]; count <= 0 returns 0 at once.
Otherwise it walks the first count 24-byte groups at [obj + 0xad8]
and adds, for every pointer in each group's [begin, end) range, the
qword at [pointer + 0x10] to a 64-bit wrapping total.

State shapes (all plain dicts, no binary layout):

- An aggregate object is ``{"count": int, "groups": [[...], ...]}``
  where each group is a list of the + 0x10 values of its elements,
  in range order. Valid inputs have len(groups) == count when
  count > 0; the model iterates the first count groups.
- An outer object is ``{"field788": member}`` mirroring the qword
  at outer + 0x788, and a member object is ``{"field30": obj}``
  mirroring the qword at member + 0x30. ``out`` is modelled as a
  one-element list, mirroring the rsi pointer the getter stores to.

Model-side notes (not binary behavior, stated explicitly): the
binary has no null checks and would fault on a dangling pointer;
a missing field raises KeyError, mirroring a fault. The binary
processes element pairs with SIMD paddq and handles a lone final
element separately; the observable total is the plain sum, which
the model computes directly. The total wraps at 64 bits, as the
binary's paddq/addq do; tests stay inside the range where wrapping
is invisible except for one explicit wrap test.
"""

MASK64 = (1 << 64) - 1


def _exact_int(value, name):
    """Reject bool/non-integer operands aliasing a native field."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _exact_shape(value, kind, name, allowed=None):
    """Reject containers aliasing a documented plain shape.

    The state shapes above are plain dicts and lists.  Without this
    gate a bytes/bytearray group is summed as its byte values, a dict
    group as its keys, and a dict ``out`` accepts the store at key 0
    -- none of which is the documented shape, and all silently.
    """
    if type(value) is not kind or (allowed is not None and (
            any(type(key) is not str for key in value)
            or not set(value) <= allowed)):
        raise ValueError("%s must be an exact %s" % (name, kind.__name__))
    return value


def _s32(value):
    """Wrap an integer to signed 32-bit, as the binary's count load does."""
    value = _exact_int(value, "count") & 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def aggregate_sum(obj):
    """Aggregate sum 0x5f6acb0: sum of + 0x10 fields over groups.

    Returns 0 when the signed 32-bit count at + 0x50 is <= 0.
    Otherwise sums every element's value across the first count
    groups, wrapping at 64 bits.
    """
    # Read count at its native signed 32-bit width, as the binary does:
    # a raw dword with the sign bit set is a non-positive count.
    _exact_shape(obj, dict, "aggregate object", {"count", "groups"})
    count = _s32(obj["count"])
    if count <= 0:
        return 0
    groups = _exact_shape(obj["groups"], list, "groups")
    if len(groups) < count:
        raise ValueError("fewer groups than count")
    total = 0
    for group in groups[:count]:
        _exact_shape(group, list, "group")
        for value in group:
            total = (total + _exact_int(value, "element value")) & MASK64
    return total


def forwarding_stub(member):
    """Forwarding stub 0x5d8c9d0: tail-jump to the aggregate.

    Loads the aggregate object at [member + 0x30] and returns the
    aggregate's result unchanged.
    """
    _exact_shape(member, dict, "member object", {"field30"})
    return aggregate_sum(member["field30"])


def aggregate_sum_getter(outer, out):
    """Getter 0x5eeb650: *out = aggregate sum, return 1.

    Loads the member at [outer + 0x788], forwards it through the
    stub to the aggregate, stores the result to out[0], and returns
    1 unconditionally. There is no null check anywhere in this
    behavior; a missing field raises KeyError, mirroring a fault.
    """
    _exact_shape(outer, dict, "outer object", {"field788"})
    member = outer["field788"]
    # The store target is a distinct one-element list, not a
    # piece of the object being summed: out aliasing the
    # aggregate's groups list (or a group, the member, or the
    # outer) let the result store replace a group with the
    # total, corrupting the aggregate the getter just read.
    # Refuse the alias before the walk or any store.
    _obj = member.get("field30") if type(member) is dict else None
    _groups = _obj.get("groups") if type(_obj) is dict else None
    if out is outer or out is member or out is _obj or out is _groups or (
            type(_groups) is list
            and any(out is _g for _g in _groups)):
        raise ValueError("out must not alias the aggregate object")
    result = forwarding_stub(member)
    # Validate the store target before mutating it: ``out`` is the
    # documented one-element list, not any object accepting [0] = x
    # (a dict would silently take the store at key 0).
    _exact_shape(out, list, "out")
    if len(out) != 1:
        raise ValueError("out must be a one-element list")
    out[0] = result
    return 1
