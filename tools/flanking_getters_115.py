"""Python model of node #115's flanking getters 0x5eeb220/0x5eeb3a0/0x5eeb3c0.

Implements the semantics pinned by
research/work-items/RE-001-flanking-getters-115. The three getters are
the still-unmapped getters flanking the mapped 0x5eeb250..0x5eeb741 run:
one virtual-call predicate getter, one stub-delegating getter, and one
refresh-then-signed-field getter. Each stores to *out and returns 1
unconditionally, with no null check anywhere in the binary.

State shapes (all plain dicts, no binary layout):

- The virtual getter takes (out, obj): obj is ``{"vptr": {"slot478":
  callable}}`` mirroring the qword at obj + 0x0 (the vptr) and the
  slot at vptr + 0x478. The slot is called with obj, mirroring the
  binary passing rdx (obj) in rdi, and only its low byte survives
  (movzbl), so *out is the low byte of the slot's return.
- The delegating getter takes (outer, out, target): outer is
  ``{"field788": member}`` mirroring the qword at outer + 0x788, and
  member is ``{"field28": sub}`` mirroring the qword at member + 0x28.
  ``target`` is a callable modelling the 0x5f90da0 computation by
  contract (its full walk is not modelled here); it is called with
  sub and its full 64-bit return is stored.
- The refresh getter takes (out, obj, refresh): obj is ``{"field700":
  refresh_arg, "field1440": int}`` mirroring the qwords at obj + 0x700
  and obj + 0x1440. ``refresh`` is a callable modelling 0x60d5390 by
  contract; it is called with the +0x700 value and its return is
  ignored, then *out is the sign-extended 32-bit field at +0x1440.

``out`` is modelled as a one-element list, mirroring the rsi pointer
the getters store to.

Model-side notes (not binary behavior, stated explicitly): the binary
has no null checks and would fault on a dangling pointer; a missing
field raises KeyError, mirroring a fault. Field values are read at
their native width: the delegating getter's stored result is a qword
(wrapping modulo 2**64) and the refresh field is a signed 32-bit
dword sign-extended by movslq, so a raw dword such as 0xffffffff
reads back as -1. The delegating getter's target
and the refresh getter's refresh are caller-supplied stand-ins for
by-contract callees, not claims about those callees' internals.
"""

MASK64 = (1 << 64) - 1


def _exact_int(value, name):
    # A native-width field/result is an exact integer: bool must not
    # alias 1/0, and float/str/None are refused, not masked.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer, got %r" % (name, value))
    return value


def _exact_record(value, name):
    # Records are plain dicts: a dict subclass overriding
    # __getitem__ can fabricate a vptr/member/field that is not
    # stored, so only the exact spelling is read.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict, got %r" % (name, value))
    return value


def _exact_out(out):
    # out is a one-element list: a list subclass can drop the
    # store while the getter still returns 1.
    if type(out) is not list or len(out) < 1:
        raise ValueError("out must be an exact non-empty list, got %r" % (out,))
    return out


def _u64(value, name="target result"):
    # The stored result is one qword: read it at 64-bit width.
    return _exact_int(value, name) & MASK64


def _signed32(value, name="field1440"):
    # movslq reads the low dword and sign-extends it: a raw
    # 0xffffffff is -1, and bits above the dword never participate.
    value = _exact_int(value, name) & 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def virtual_getter(out, obj):
    """Getter 0x5eeb220: *out = low_byte(virtual_slot_0x478(obj))."""
    _exact_out(out)
    _exact_record(obj, "obj")
    slot = _exact_record(obj["vptr"], "vptr")["slot478"]
    out[0] = _exact_int(slot(obj), "slot478 result") & 0xFF
    return 1


def delegating_getter(outer, out, target):
    """Getter 0x5eeb3a0 via stub 0x5d8c9c0: *out = target([member + 0x28])."""
    _exact_out(out)
    _exact_record(outer, "outer")
    member = _exact_record(outer["field788"], "member")
    sub = member["field28"]
    out[0] = _u64(target(sub))
    return 1


def refresh_field_getter(out, obj, refresh):
    """Getter 0x5eeb3c0: refresh(obj + 0x700); *out = sign_extend32([obj + 0x1440])."""
    _exact_out(out)
    _exact_record(obj, "obj")
    refresh_arg = obj["field700"]
    # Validate the stored field before the refresh side effect,
    # so a refused field leaves refresh uncalled and out untouched.
    value = _signed32(obj["field1440"])
    refresh(refresh_arg)
    out[0] = value
    return 1
