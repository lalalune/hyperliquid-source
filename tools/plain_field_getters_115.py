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
        # Static refusal: formatting the rejected value with %r
        # invoked its __repr__, so a raising repr replaced this
        # ValueError with its own exception (and any repr side
        # effect ran on the refusal path itself).
        raise ValueError("%s is not an exact integer" % name)
    return value


def _u64(value):
    # The getters load one qword: read it at 64-bit width.
    return _exact(value) & MASK64


def _signed32(value):
    # movslq reads the low dword and sign-extends it: a raw
    # 0xffffffff is -1, and bits above the dword never participate.
    value = _exact(value) & 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def _exact_dict(value, name, keys):
    # The state shapes are plain dicts: a list or string record
    # crashed raw on its field read, a dict subclass can lie
    # through __getitem__ about the member or sub-object a
    # getter loads, and a foreign __getitem__ spelling was
    # walked as a record. The documented shapes are closed, so
    # an extra key is a field the modelled object does not have.
    # Only the records on a getter's own read path are checked,
    # so an unread sub-object spelling stays unread, and a
    # missing documented field still raises KeyError.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    # A str-subclass key hashes and compares equal to the
    # documented field name, so it slips past the closed-shape
    # set difference below while spelling the field through a
    # foreign type; the documented keys are exact strs.
    if any(type(key) is not str for key in value):
        raise ValueError("%s has non-exact keys" % name)
    if set(value) - keys:
        raise ValueError("%s has undocumented keys" % name)
    return value


_OUTER_KEYS = {"field788"}
_MEMBER_KEYS = {"field30", "field8e8", "field928"}
_SUB30_KEYS = {"fieldb30", "field1008"}
_SUB8E8_KEYS = {"fieldcd0", "fielda70", "fielda78"}


def _store(out, value):
    # ``out`` is the documented one-element list mirroring the rsi
    # pointer: a dict would silently take the store at key 0, an
    # empty list crashed with IndexError, and a longer list was
    # accepted. Refuse anything else before mutating it.
    if type(out) is not list or len(out) != 1:
        raise ValueError("out must be a one-element list")
    out[0] = value


def _pinned(name, expected):
    # MASK64 is the qword width getters B-F
    # (0x5eeb270/0x5eeb2f0/0x5eeb320/0x5eeb350/0x5eeb380) load their
    # fields at before storing to *out: rebound or deleted, another
    # field width passed as the recorded plain field getters.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK64', 0xffffffffffffffff)

def getter_a(outer, out):
    """Getter 0x5eeb250: *out = sign_extend32([sub30 + 0xb30])."""
    _pinned_constants()
    member = _exact_dict(
        _exact_dict(outer, "outer", _OUTER_KEYS)["field788"],
        "member", _MEMBER_KEYS)
    sub30 = _exact_dict(member["field30"], "sub30", _SUB30_KEYS)
    _store(out, _signed32(sub30["fieldb30"]))
    return 1


def getter_b(outer, out):
    """Getter 0x5eeb270: *out = [sub30 + 0x1008]."""
    _pinned_constants()
    member = _exact_dict(
        _exact_dict(outer, "outer", _OUTER_KEYS)["field788"],
        "member", _MEMBER_KEYS)
    sub30 = _exact_dict(member["field30"], "sub30", _SUB30_KEYS)
    _store(out, _u64(sub30["field1008"]))
    return 1


def getter_c(outer, out):
    """Getter 0x5eeb2f0: *out = [sub8e8 + 0xcd0]."""
    _pinned_constants()
    member = _exact_dict(
        _exact_dict(outer, "outer", _OUTER_KEYS)["field788"],
        "member", _MEMBER_KEYS)
    sub8e8 = _exact_dict(member["field8e8"], "sub8e8", _SUB8E8_KEYS)
    _store(out, _u64(sub8e8["fieldcd0"]))
    return 1


def getter_d(outer, out):
    """Getter 0x5eeb320: *out = [sub8e8 + 0xa70]."""
    _pinned_constants()
    member = _exact_dict(
        _exact_dict(outer, "outer", _OUTER_KEYS)["field788"],
        "member", _MEMBER_KEYS)
    sub8e8 = _exact_dict(member["field8e8"], "sub8e8", _SUB8E8_KEYS)
    _store(out, _u64(sub8e8["fielda70"]))
    return 1


def getter_e(outer, out):
    """Getter 0x5eeb350: *out = [sub8e8 + 0xa78]."""
    _pinned_constants()
    member = _exact_dict(
        _exact_dict(outer, "outer", _OUTER_KEYS)["field788"],
        "member", _MEMBER_KEYS)
    sub8e8 = _exact_dict(member["field8e8"], "sub8e8", _SUB8E8_KEYS)
    _store(out, _u64(sub8e8["fielda78"]))
    return 1


def getter_f(outer, out):
    """Getter 0x5eeb380: *out = [member + 0x928]."""
    _pinned_constants()
    member = _exact_dict(
        _exact_dict(outer, "outer", _OUTER_KEYS)["field788"],
        "member", _MEMBER_KEYS)
    _store(out, _u64(member["field928"]))
    return 1
