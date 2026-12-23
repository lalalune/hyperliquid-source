"""Python model of node #115's default-gated predicate getter 0x5eeb7a0
and its default implementation 0x5d89610.

Implements the semantics pinned by
research/work-items/RE-001-default-gated-predicate-getter-115. The
getter takes (outer, out): it loads the member at [outer + 0x788],
loads the virtual object at [member + 0x950], loads the virtual slot
at [vtable + 0x28], and compares it against the default
implementation's address (the RELATIVE addend of the .got slot at
0x64ed2d0). On the default arm it stores 0 without calling anything
and returns 1; on the override arm it calls the slot with (obj,
[member + 0x30] + 0x40), stores the movzbl-masked low byte of the
return, and returns 1. Both arms return 1 unconditionally, and there
is no null check anywhere.

State shapes (all plain dicts, no binary layout):

- An outer object is ``{"field788": member}`` mirroring the qword
  at outer + 0x788, and a member object is ``{"field950": obj,
  "field30": int}`` mirroring the qwords at member + 0x950 and
  member + 0x30. ``out`` is modelled as a one-element list,
  mirroring the rsi pointer the getter stores to.
- A virtual object is ``{"slot": slot}`` where slot is either the
  ``DEFAULT_SLOT`` sentinel (mirroring the default implementation
  0x5d89610) or a callable taking (obj, arg) and returning an int,
  mirroring an overriding implementation.

Model-side notes (not binary behavior, stated explicitly): the
binary has no null checks and would fault on a dangling pointer;
a missing field raises KeyError, mirroring a fault. The override
body varies by class and is supplied by the caller as a callable;
only its calling convention and the low-byte masking are pinned.
The argument [member + 0x30] + 0x40 wraps at 64 bits, as the
binary's addq does. ``field30`` and the override's return are read
as exact integers: bool/float/str/None are refused with ValueError
instead of aliasing 1/0 or crashing inside the add/mask, while
wide/negative exact integers still wrap (qword argument, low-byte
return). ``field30`` is read only on the override arm, so a
malformed one stays unread on the default arm.
"""

MASK64 = (1 << 64) - 1

#: Sentinel for the default implementation 0x5d89610 (xor eax, eax;
#: ret). The binary compares the slot against the .got slot at
#: 0x64ed2d0, whose RELATIVE addend is 0x5d89610.
DEFAULT_SLOT = "default-0x5d89610"

def _pinned(name, expected):
    # DEFAULT_SLOT is the sentinel spelling the
    # default implementation 0x5d89610 the getter
    # 0x5eeb7a0 compares the vtable slot against
    # (the .got slot 0x64ed2d0 RELATIVE addend),
    # and MASK64 the qword mask the override
    # argument [member + 0x30] + 0x40 wraps at:
    # rebound, another slot spelling took the
    # default arm (storing 0 without the override
    # call) or the real default was called as an
    # override, and the argument wrapped at
    # another width.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('MASK64', (1 << 64) - 1)
    _pinned('DEFAULT_SLOT', "default-0x5d89610")




def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer, got %r"
                         % (name, value))
    return value


def _check_out(out):
    # ``out`` is the documented one-element list mirroring the rsi
    # pointer: a dict would silently take the store at key 0, an
    # empty list crashed with IndexError (on the override arm only
    # after the slot had already been called), and a longer list
    # was accepted. Refuse anything else before any call or store.
    if type(out) is not list or len(out) != 1:
        raise ValueError("out must be a one-element list")


def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript would load the member/obj/slot/field30 from a
    # field stored under a key that is not the field name. Only an
    # exact str key spells the field; a missing one keeps KeyError,
    # and fields on unread arms stay unread.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def default_predicate(obj, arg):
    """Default implementation 0x5d89610: returns 0, ignores args."""
    _pinned_constants()
    return 0


def predicate_getter(outer, out):
    """Getter 0x5eeb7a0: *out = default-gated predicate, return 1.

    Default arm: slot is DEFAULT_SLOT, so *out = 0 with no call.
    Override arm: *out = movzbl(override(obj, [member + 0x30] + 0x40)).
    Always returns 1.
    """
    _pinned_constants()
    # The state shapes are plain dicts: a dict subclass can lie
    # through __getitem__ about the member/obj/slot loaded here.
    for value, name in ((outer, "outer"),):
        if type(value) is not dict:
            raise ValueError("%s must be an exact dict" % name)
    member = _field(outer, "field788")
    if type(member) is not dict:
        raise ValueError("member must be an exact dict")
    obj = _field(member, "field950")
    if type(obj) is not dict:
        raise ValueError("obj must be an exact dict")
    slot = _field(obj, "slot")
    # The binary compares the slot against the default
    # implementation's address by value. The model carries that
    # address as a plain string, so an equal string rebuilt by
    # the caller (joined, decoded, deserialized) is the same
    # default slot; an identity check sent it down the override
    # arm, which then tried to call the string.
    # Exact str only: a str subclass compares through its own
    # __eq__, so a callable override slot could alias the
    # default address and never be called.
    if type(slot) is str and slot == DEFAULT_SLOT:
        _check_out(out)
        out[0] = 0
        return 1
    # Refuse a malformed out before the override is called, so a
    # refused store never leaves a call already made behind it.
    _check_out(out)
    if not callable(slot):
        raise ValueError("slot must be DEFAULT_SLOT or callable")
    arg = (_exact_int(_field(member, "field30"), "field30") + 0x40) & MASK64
    result = _exact_int(slot(obj, arg), "override return") & 0xFF
    # The override may have resized ``out`` while it ran; refuse a
    # store target that is no longer the one-element list instead of
    # crashing raw or storing into a slot the caller did not spell.
    _check_out(out)
    out[0] = result
    return 1
