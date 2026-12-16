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


def _signed32(value, name):
    # The leaf loads one dword and the getter cltq-sign-extends
    # it: a raw 0xffffffff is -1, bits above the dword are absent.
    # The field is read exactly: bool and non-integer spellings
    # refuse instead of aliasing a dword value.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def _map(value, name):
    # State shapes are plain dicts (subclasses stay readable); a
    # non-dict shape is a modelling gap refused with ValueError
    # instead of a TypeError from the subscript. Missing keys keep
    # raising KeyError, mirroring the unchecked dereference.
    if not isinstance(value, dict):
        raise ValueError("%s is not a map: %r" % (name, value))
    return value


def _out(out):
    # ``out`` is modelled as a one-element list. A dict {0: ...}
    # silently took the store, a longer list hid the extra slot,
    # and empty/tuple/str outs crashed with IndexError/TypeError;
    # refuse anything but the exact one-element list, before the
    # leaf runs, so a bad out never leaves a partial store.
    if type(out) is not list or len(out) != 1:
        raise ValueError("out is not a one-element list: %r" % (out,))
    return out


def leaf_a(arg):
    """Leaf 0x5f12a10: return signed32([inner + 0x10])."""
    inner = _map(_map(arg, "arg")["field8"], "field8")
    return _signed32(inner["field10"], "field10")


def leaf_b(arg):
    """Leaf 0x5f12a20: return signed32([inner + 0x28])."""
    inner = _map(_map(arg, "arg")["field8"], "field8")
    return _signed32(inner["field28"], "field28")


def getter_a(outer, out):
    """Getter 0x5eeb400: *out = sign_extend(leaf_a(member + 0x8f0))."""
    _out(out)
    member = _map(_map(outer, "outer")["field788"], "field788")
    out[0] = leaf_a(member["field8f0"])
    return 1


def getter_b(outer, out):
    """Getter 0x5eeb430: *out = sign_extend(leaf_b(member + 0x8f0))."""
    _out(out)
    member = _map(_map(outer, "outer")["field788"], "field788")
    out[0] = leaf_b(member["field8f0"])
    return 1
