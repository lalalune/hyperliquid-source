"""Python model of node #115's rdx-arg getters 0x5eeb6c0/0x5eeb6e0/
0x5eeb700/0x5eeb720 and their leaves 0x5e4b550/0x5e4b560/0x5fc9610.

Implements the semantics pinned by
research/work-items/RE-001-rdx-getters-115. All four getters share
one shape: arguments (outer, out, obj); the outer object is IGNORED
by every getter; each stores one qword to ``out`` (modelled as a
one-element list) and returns 1 unconditionally.

State shapes (all plain dicts, no binary layout):

- A leaf550 object is ``{"slot68": {"field_e0": value}}``: ``slot68``
  mirrors the qword at obj + 0x68, ``field_e0`` the qword at
  slot + 0xe0.
- A leaf560 object is ``{"head_first": node_or_None}``: ``None``
  stands for the empty list (first node equal to the head itself),
  otherwise ``node`` is ``{"payload": value}`` mirroring [first +
  0x10]. The refresh call is modelled as a caller-supplied callable
  receiving the object; the binary passes obj + 0x700 and ignores
  the return, which the README states explicitly.
- A getter E object is ``{"count": signed_int, "ptr": value}``:
  ``count`` mirrors the signed 32-bit value at obj + 0x1104,
  ``ptr`` the qword at obj + 0x1128.
- A getter F value is a signed 32-bit int mirroring [obj + 0x1100].

Model-side guards (not binary behavior, stated explicitly): the
binary has no null checks and would fault on a dangling pointer.
``leaf560`` returns MASK64 for the empty list, matching the binary's
0xffffffffffffffff in rax (signed -1).
"""

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _exact(value, name="field"):
    if type(value) is not int:
        # Static refusal: %r on the rejected value invoked its
        # __repr__, so a raising repr replaced this ValueError
        # with its own exception on the refusal path itself.
        raise ValueError("%s is not an exact integer" % name)
    return value


def _exact_dict(value, name, allowed):
    # State shapes are plain dicts: a dict subclass can lie
    # through __getitem__ about the slot the leaf loads, and a
    # str-subclass key can lie through __hash__/__eq__ to spell
    # a field name (slot68/count/head_first/...) it is not.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    for key in value:
        if type(key) is not str:
            raise ValueError("%s keys must be exact strings" % name)
        # An undocumented extra key hides beside the shape the
        # packet pins, so the record is not the documented one.
        if key not in allowed:
            raise ValueError("%s carries undocumented keys" % name)
    return value


def _field(record, name, owner):
    # A missing documented field is a malformed record like any
    # other spelling the guards refuse: it leaked a raw KeyError
    # (in leaf560 only after refresh had already run) instead of
    # the ValueError every other shape refusal raises. Fields on
    # unread arms are never demanded through here.
    if not any(type(key) is str and key == name for key in record):
        raise ValueError("%s is missing field %s" % (owner, name))
    return record[name]


def _exact_out(out):
    # ``out`` is the documented one-element list: a dict would
    # silently take the store at key 0. Checked before any leaf
    # or refresh call, so no callee runs on a malformed store.
    if type(out) is not list or len(out) != 1:
        raise ValueError("out must be a one-element list")
    return out


def _to_signed32(value):
    value = _exact(value) & MASK32
    return value - (1 << 32) if value >= (1 << 31) else value


def leaf550(obj):
    """Leaf 0x5e4b550: return [[obj + 0x68] + 0xe0], no null check.

    The load at 0x5e4b558 is a qword ``mov 0xe0(%rax),%rax``, so the
    returned value is read at qword width.
    """
    _exact_dict(obj, "obj", {"slot68"})
    slot = _exact_dict(_field(obj, "slot68", "obj"), "slot68",
                       {"field_e0"})
    return _exact(_field(slot, "field_e0", "slot68"),
                  "field_e0") & MASK64


def leaf560(obj, refresh):
    """Leaf 0x5e4b560.

    Calls ``refresh`` first (the binary's 0x60d5390 on obj + 0x700,
    by contract, return ignored), then returns MASK64 (signed -1)
    for the empty list or the first node's payload otherwise.
    """
    _exact_dict(obj, "obj", {"head_first"})
    # The pre-refresh head is validated (existence, shape and
    # the payload qword itself) before refresh runs, so a
    # malformed record cannot run the callee and only then
    # refuse: a missing or non-integer payload previously ran
    # refresh first and leaked KeyError / refused afterwards.
    first = _field(obj, "head_first", "obj")
    if first is not None:
        _exact_dict(first, "head_first", {"payload"})
        _exact(_field(first, "payload", "head_first"), "payload")
    if not callable(refresh):
        raise ValueError("refresh must be callable")
    refresh(obj)
    # The leaf calls refresh first and loads the head after
    # it, so the head is re-read here: a refresh that
    # installs, clears or replaces the first node decides
    # the result, not the stale pre-refresh reference.
    first = _field(obj, "head_first", "obj")
    if first is None:
        return MASK64
    _exact_dict(first, "head_first", {"payload"})
    # mov 0x10(%rax),%rax at 0x5e4b583: payload is a qword load.
    return _exact(_field(first, "payload", "head_first"),
                  "payload") & MASK64


def leaf610_raw(value32):
    """Leaf 0x5fc9610 raw return, quirk included.

    The leaf loads the signed 32-bit value, tests it, and sets only
    the low byte of eax: the raw return keeps the loaded value's
    upper 24 bits and forces the low byte to 1 (positive) or 0
    (zero or negative). It is NOT a clean 0/1.
    """
    value = _to_signed32(value32)
    return (value & 0xFFFFFF00) | (1 if value > 0 else 0)


def getter_c(outer, out, obj):
    """Getter 0x5eeb6c0: *out = leaf550(obj); return 1. Outer ignored."""
    _exact_out(out)
    out[0] = leaf550(obj)
    return 1


def getter_d(outer, out, obj, refresh):
    """Getter 0x5eeb6e0: *out = leaf560(obj); return 1. Outer ignored."""
    _exact_out(out)
    result = leaf560(obj, refresh)
    # The refresh callee ran between the store-target check and
    # the store: a refresh that cleared or extended ``out``
    # crashed raw with IndexError or took the store into a
    # longer list the caller never spelled. Recheck the exact
    # one-element shape before storing.
    _exact_out(out)
    out[0] = result
    return 1


def getter_e(outer, out, obj):
    """Getter 0x5eeb700: *out = ptr if count > 0 else 0; return 1."""
    _exact_out(out)
    _exact_dict(obj, "obj", {"count", "ptr"})
    count = _to_signed32(_field(obj, "count", "obj"))
    # mov 0x1128(%rdx),%rax / mov %rax,(%rsi): ptr moves as a qword.
    # ptr is only read on the positive arm, so a missing ptr
    # stays unread (and unrefused) when count <= 0.
    out[0] = (_exact(_field(obj, "ptr", "obj"), "ptr") & MASK64) \
        if count > 0 else 0
    return 1


def getter_f(outer, out, value32):
    """Getter 0x5eeb720: *out = movzbl(leaf610(obj + 0x1100)).

    The movzbl keeps only the leaf's low byte, so the stored value
    is exactly 1 iff the signed 32-bit value is positive, else 0.
    Outer ignored; ``value32`` mirrors [obj + 0x1100].
    """
    _exact_out(out)
    out[0] = leaf610_raw(value32) & 0xFF
    return 1
