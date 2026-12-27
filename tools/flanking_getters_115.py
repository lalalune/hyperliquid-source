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


def _u64(value, name="target result"):
    # The stored result is one qword: read it at 64-bit width.
    return _exact_int(value, name) & MASK64


def _signed32(value, name="field1440"):
    # movslq reads the low dword and sign-extends it: a raw
    # 0xffffffff is -1, and bits above the dword never participate.
    value = _exact_int(value, name) & 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def _check_out(out):
    # `out` is the one-element list modelling the store pointer:
    # validate it before invoking any callee, so a tuple/dict/
    # wrong-length sink cannot run the slot/target/refresh side
    # effect and only then crash (or silently alias) on the store.
    if type(out) is not list or len(out) != 1:
        raise ValueError("out must be a one-element list")


def _exact_dict(value, name):
    # The state shapes are plain dicts: a dict subclass can lie
    # through __getitem__ about the member/slot/field a getter
    # loads, and a foreign mapping spelling is not that shape.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _field(record, name):
    # Only an exact str key is the stored field: a str-subclass
    # key hash-equals the documented name, so record[name]
    # spelled the vptr/slot/member/refresh field from a field
    # nobody stored under that name. A missing exact field
    # keeps the documented KeyError fault mirroring.
    if type(record) is not dict:
        raise ValueError("record must be an exact dict")
    for key in record:
        if type(key) is str and key == name:
            return record[key]
    raise KeyError(name)


def _callable(value, name):
    # callable() only checks the slot exists: a callee whose
    # metaclass __call__ property raises on access passed this
    # gate and leaked that raw exception at the call site,
    # after out was checked. Probe __call__ contained, like
    # the indexed loop's callee gate.
    try:
        ok = callable(value)
        if ok:
            value.__call__
    except Exception:
        ok = False
    if not ok:
        raise ValueError("%s must be callable" % name)
    return value


def virtual_getter(out, obj):
    """Getter 0x5eeb220: *out = low_byte(virtual_slot_0x478(obj))."""
    _check_out(out)
    slot = _callable(_field(_field(obj, "vptr"), "slot478"),
                     "slot478")
    result = _exact_int(slot(obj), "slot478 result") & 0xFF
    # The slot may have mutated `out` (cleared/appended): re-check
    # the one-element store pointer before storing, so the store
    # neither crashes raw nor lands in a resized list.
    _check_out(out)
    out[0] = result
    return 1


def delegating_getter(outer, out, target):
    """Getter 0x5eeb3a0 via stub 0x5d8c9c0: *out = target([member + 0x28])."""
    _check_out(out)
    _callable(target, "target")
    member = _field(outer, "field788")
    result = _u64(target(_field(member, "field28")))
    _check_out(out)  # target may have resized `out`; see above
    out[0] = result
    return 1


def refresh_field_getter(out, obj, refresh):
    """Getter 0x5eeb3c0: refresh(obj + 0x700); *out = sign_extend32([obj + 0x1440])."""
    _check_out(out)
    _callable(refresh, "refresh")
    # Both fields must exist under their exact keys before
    # refresh runs; the +0x1440 value itself is still read
    # (and validated) after refresh, preserving the native
    # refresh-then-read order -- a refresh that respells the
    # field key leaves no exact field to read.
    refresh_arg = _field(obj, "field700")
    _field(obj, "field1440")
    refresh(refresh_arg)
    result = _signed32(_field(obj, "field1440"))
    _check_out(out)  # refresh may have resized `out`; see above
    out[0] = result
    return 1
