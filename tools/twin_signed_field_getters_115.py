"""Python model of node #115's twin signed-field getters 0x5eeb400/0x5eeb430
and their leaves 0x5f12a10/0x5f12a20.

Implements the semantics pinned by
research/work-items/RE-001-twin-signed-field-getters-115. Each getter
takes (outer, out): it loads the member at [outer + 0x788], forms
arg = member + 0x8f0, calls its leaf with that arg, sign-extends the
leaf's 32-bit return (cltq), stores it to *out, and returns 1
unconditionally. Leaf A returns the signed 32-bit value at
[inner + 0x10] and leaf B the signed 32-bit value at [inner + 0x28],
where inner = [arg + 0x8] in both cases. Neither getter nor leaf has
a null check anywhere.

State shapes (all plain dicts, no binary layout):

- An outer object is ``{"field788": member}`` mirroring the qword
  at outer + 0x788. A member object is ``{"field8f0": sub}``
  mirroring the sub-object at member + 0x8f0. A sub-object is
  ``{"field8": inner}`` mirroring the qword at arg + 0x8, and an
  inner object is ``{"field10": int, "field28": int}`` mirroring
  the signed 32-bit fields at inner + 0x10 and inner + 0x28.
  ``out`` is modelled as a one-element list, mirroring the rsi
  pointer the getter stores to.

Model-side notes (not binary behavior, stated explicitly): the
binary has no null checks and would fault on a dangling pointer;
a missing field raises KeyError, mirroring a fault. The leaf
field is read at its native width: the low dword is
sign-extended (the getter's cltq), so a raw 0xffffffff is -1
and bits above the dword never participate.
"""

MASK64 = (1 << 64) - 1


def _exact_shape(value, kind, name, allowed=None):
    """Reject containers aliasing a documented plain shape.

    The state shapes above are plain dicts and ``out`` is a
    one-element list. Without this gate a dict ``out`` silently
    takes the store at key 0 and the getter still returns 1, an
    empty or multi-element list stores into the wrong slot (or
    crashes), and a list outer/member/inner crashes with TypeError
    instead of refusing cleanly. A dict shape also pins its key
    set: a foreign key (or a str-subclass spelling of a field,
    which hash/eq-matches the plain field name) hides beside the
    documented record, so the getter would run over a shape that
    is not the modelled object. Only the key set is pinned; a
    missing field keeps its KeyError and a field the running
    leaf never reads stays unread.
    """
    if type(value) is not kind:
        raise ValueError("%s must be an exact %s" % (name, kind.__name__))
    if allowed is not None and (any(
            type(key) is not str for key in value)
            or not set(value) <= allowed):
        raise ValueError("%s must be an exact dict" % name)
    return value


def _signed32(value, name):
    # The leaf loads one dword and the getter cltq-sign-extends
    # it: a raw 0xffffffff is -1, bits above the dword are absent.
    # The field is read exactly: bool and non-integer spellings
    # refuse instead of aliasing a dword value.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % name)
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def leaf_a(arg):
    """Leaf 0x5f12a10: return signed32([inner + 0x10])."""
    _exact_shape(arg, dict, "arg", {"field8"})
    inner = _exact_shape(arg["field8"], dict, "inner",
                         {"field10", "field28"})
    # Inline the signed32 read: resolving it through the
    # module-level _signed32 helper let a rebound helper return
    # an arbitrary value instead of the sign-extended dword.
    _raw = inner["field10"]
    if type(_raw) is not int:
        raise ValueError("field10 is not an exact integer")
    _raw &= 0xFFFFFFFF
    return _raw - (1 << 32) if _raw >= (1 << 31) else _raw


def leaf_b(arg):
    """Leaf 0x5f12a20: return signed32([inner + 0x28])."""
    _exact_shape(arg, dict, "arg", {"field8"})
    inner = _exact_shape(arg["field8"], dict, "inner",
                         {"field10", "field28"})
    _raw = inner["field28"]
    if type(_raw) is not int:
        raise ValueError("field28 is not an exact integer")
    _raw &= 0xFFFFFFFF
    return _raw - (1 << 32) if _raw >= (1 << 31) else _raw


def getter_a(outer, out):
    """Getter 0x5eeb400: *out = sign_extend(leaf_a(member + 0x8f0))."""
    _exact_shape(outer, dict, "outer", {"field788"})
    member = _exact_shape(outer["field788"], dict, "member",
                          {"field8f0"})
    result = leaf_a(member["field8f0"])
    # Validate the store target before mutating it: ``out`` is the
    # documented one-element list, not any object accepting [0] = x
    # (a dict would silently take the store at key 0).
    _exact_shape(out, list, "out")
    if len(out) != 1:
        raise ValueError("out must be a one-element list")
    out[0] = result
    return 1


def getter_b(outer, out):
    """Getter 0x5eeb430: *out = sign_extend(leaf_b(member + 0x8f0))."""
    _exact_shape(outer, dict, "outer", {"field788"})
    member = _exact_shape(outer["field788"], dict, "member",
                          {"field8f0"})
    result = leaf_b(member["field8f0"])
    # Validate the store target before mutating it: ``out`` is the
    # documented one-element list, not any object accepting [0] = x
    # (a dict would silently take the store at key 0).
    _exact_shape(out, list, "out")
    if len(out) != 1:
        raise ValueError("out must be a one-element list")
    out[0] = result
    return 1
