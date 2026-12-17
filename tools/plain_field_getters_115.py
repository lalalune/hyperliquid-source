"""Python model of node #115's plain field getters 0x5eeb250/0x5eeb270/
0x5eeb2f0/0x5eeb320/0x5eeb350/0x5eeb380.

Implements the semantics pinned by
research/work-items/RE-001-plain-field-getters-115. Each getter takes
(outer, out): it loads the member at [outer + 0x788], then either reads
a field of a second-level sub-object or, for getter F, a field of the
member itself, stores it to *out, and returns 1 unconditionally.
Getter A reads a signed 32-bit field and sign-extends it (movslq);
the other five read 64-bit fields.

State shapes (all plain dicts, no binary layout):

- An outer object is ``{"field788": member}`` mirroring the qword
  at outer + 0x788. A member object is ``{"field30": sub30,
  "field8e8": sub8e8, "field928": int}`` mirroring the qwords at
  member + 0x30, member + 0x8e8 and member + 0x928. The +0x30
  sub-object is ``{"fieldb30": int, "field1008": int}`` and the
  +0x8e8 sub-object is ``{"fieldcd0": int, "fielda70": int,
  "fielda78": int}``. ``out`` is modelled as a one-element list,
  mirroring the rsi pointer the getter stores to.

Model-side notes (not binary behavior, stated explicitly): the
binary has no null checks and would fault on a dangling pointer;
a missing field raises KeyError, mirroring a fault. Field values
are read at their native width: getter A's movslq sign-extends
the low dword (a raw 0xffffffff is -1), and getters B-F load one
qword (wrapping modulo 2**64).
"""

MASK64 = (1 << 64) - 1


def _exact(value, name="field"):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value


def _u64(value):
    # The getters load one qword: read it at 64-bit width.
    return _exact(value) & MASK64


def _signed32(value):
    # movslq reads the low dword and sign-extends it: a raw
    # 0xffffffff is -1, and bits above the dword never participate.
    value = _exact(value) & 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def _exact_dict(value, name):
    # State shapes are plain dicts: a str/list outer, member or
    # sub-object used to crash with TypeError on the field load
    # instead of refusing the undocumented shape with ValueError.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _member(outer):
    return _exact_dict(_exact_dict(outer, "outer")["field788"], "member")


def _store(out, value):
    # ``out`` is the documented one-element list mirroring the rsi
    # pointer: a dict would silently take the store at key 0, an
    # empty list crashed with IndexError, and a longer list was
    # accepted. Refuse anything else before mutating it.
    if type(out) is not list or len(out) != 1:
        raise ValueError("out must be a one-element list")
    out[0] = value


def getter_a(outer, out):
    """Getter 0x5eeb250: *out = sign_extend32([sub30 + 0xb30])."""
    member = _member(outer)
    _store(out, _signed32(_exact_dict(member["field30"], "field30")["fieldb30"]))
    return 1


def getter_b(outer, out):
    """Getter 0x5eeb270: *out = [sub30 + 0x1008]."""
    member = _member(outer)
    _store(out, _u64(_exact_dict(member["field30"], "field30")["field1008"]))
    return 1


def getter_c(outer, out):
    """Getter 0x5eeb2f0: *out = [sub8e8 + 0xcd0]."""
    member = _member(outer)
    _store(out, _u64(_exact_dict(member["field8e8"], "field8e8")["fieldcd0"]))
    return 1


def getter_d(outer, out):
    """Getter 0x5eeb320: *out = [sub8e8 + 0xa70]."""
    member = _member(outer)
    _store(out, _u64(_exact_dict(member["field8e8"], "field8e8")["fielda70"]))
    return 1


def getter_e(outer, out):
    """Getter 0x5eeb350: *out = [sub8e8 + 0xa78]."""
    member = _member(outer)
    _store(out, _u64(_exact_dict(member["field8e8"], "field8e8")["fielda78"]))
    return 1


def getter_f(outer, out):
    """Getter 0x5eeb380: *out = [member + 0x928]."""
    member = _member(outer)
    _store(out, _u64(member["field928"]))
    return 1
