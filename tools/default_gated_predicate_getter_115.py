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


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer, got %r"
                         % (name, value))
    return value


def default_predicate(obj, arg):
    """Default implementation 0x5d89610: returns 0, ignores args."""
    return 0


def predicate_getter(outer, out):
    """Getter 0x5eeb7a0: *out = default-gated predicate, return 1.

    Default arm: slot is DEFAULT_SLOT, so *out = 0 with no call.
    Override arm: *out = movzbl(override(obj, [member + 0x30] + 0x40)).
    Always returns 1.
    """
    # `out` models the rsi pointer to one qword cell: only a
    # one-element list is that cell. A dict silently absorbed
    # the store at key 0. Both arms store, so refuse the shape
    # before either arm runs.
    if type(out) is not list or len(out) != 1:
        raise ValueError("out is not a one-element list: %r" % (out,))
    member = outer["field788"]
    obj = member["field950"]
    slot = obj["slot"]
    # The binary compares the slot against the default
    # implementation's address by value. The model carries that
    # address as a plain string, so an equal string rebuilt by
    # the caller (joined, decoded, deserialized) is the same
    # default slot; an identity check sent it down the override
    # arm, which then tried to call the string.
    # Read the slot spelling exactly: a str subclass can answer
    # __eq__ with True for a slot that is not the default
    # implementation, taking the default arm without any call.
    # An exact rebuilt string still compares by value.
    if type(slot) is str and slot == DEFAULT_SLOT:
        out[0] = 0
        return 1
    if not callable(slot):
        raise ValueError("slot is not a callable override: %r" % (slot,))
    arg = (_exact_int(member["field30"], "field30") + 0x40) & MASK64
    out[0] = _exact_int(slot(obj, arg), "override return") & 0xFF
    return 1
