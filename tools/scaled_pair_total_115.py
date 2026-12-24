"""Model of node #115 scaled pair total 0x5f09a50.

The window takes one object (rdi) plus two arguments (rsi, rdx)
that it passes through unchanged to two gated virtual calls. The
object holds two subobjects at + 0xa50 and + 0xa58. For each
subobject the window reads the function pointer at + 0x68 of the
record the subobject points to (the qword at the subobject itself,
then + 0x68 of that record). When that pointer equals the sentinel
address 0x5f04d70 the call is skipped and the subobject contributes
0; otherwise the window calls the pointer with (subobject, rsi,
rdx) and the first call's result starts the running total while
the second call's result is added to it, in 64-bit wrapping
arithmetic.

If the total is 0 the window returns (0, 0) at once. Otherwise it
reads the cap at object + 0xa70; a zero cap also returns (0, 0).
Otherwise the total is clamped down to the cap (clamped =
min(total, cap)), the scale is the unsigned quotient of the field
at object + 0xa68 divided by the cap, and the window returns
(scale * clamped, clamped), the product again in 64-bit wrapping
arithmetic. The remainder of the division is discarded.

The identities of the two virtual functions and the meanings of
the + 0xa68 / + 0xa70 fields are not established by this window
alone and are recorded as unknowns in the work-item README; the
model takes the contributions and the two fields as inputs.
"""

MASK = (1 << 64) - 1

SENTINEL = 0x5F04D70


def _exact_qword(value, name):
    # Static refusal: never render the refused value, whose __repr__
    # may itself raise instead of the documented ValueError.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % name)
    return value & MASK


def _field(obj, name, what):
    # A modelled field deleted after construction is a malformed
    # spelling like any other: refuse with ValueError instead of
    # crashing raw with AttributeError on the slot/contribution
    # reads below. Only an exact str key in the instance dict is
    # the stored field: membership plus subscript also found a
    # str-subclass key hash-equal to slot_fn/contribution, so the
    # gate/call read a field nobody stored under that name.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r" % (what, name))


class Subobject:
    """One of the + 0xa50 / + 0xa58 subobjects.

    slot_fn is the + 0x68 function pointer of the record the
    subobject points to, or None when it equals the sentinel
    0x5f04d70 (the skipped case). contribution is the value the
    virtual call returns for the window's (rsi, rdx) arguments;
    it is unused when slot_fn is None.
    """

    def __init__(self, slot_fn, contribution=0):
        self.slot_fn = slot_fn
        self.contribution = contribution

    @property
    def is_default(self):
        slot_fn = _field(self, "slot_fn", "subobject")
        return slot_fn is None or \
            _exact_qword(slot_fn, "slot_fn") == SENTINEL

    def call(self, arg1, arg2):
        if self.is_default:
            return 0  # contribution and arguments unread here
        # The window passes rsi/rdx through unchanged: they
        # are qwords, so a bool/string/float spelling is not
        # an argument the virtual call ever receives.
        _exact_qword(arg1, "arg1")
        _exact_qword(arg2, "arg2")
        return _exact_qword(
            _field(self, "contribution", "subobject"), "contribution")


def _pinned(name, expected):
    # MASK is the qword width the 0x5f09a50 window reads slot pointers,
    # contributions, cap and scale at and wraps its total/product in,
    # and SENTINEL the recorded 0x5f04d70 slot address whose call is
    # skipped: rebound or deleted, another width or skipped slot passed
    # as the recorded scaled pair total.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK', 0xffffffffffffffff)
    _pinned('SENTINEL', 0x5f04d70)

def pair_total(first, second, arg1, arg2):
    """The running total of the two gated calls (0x5f09a50 core)."""
    # The two inputs are the modelled + 0xa50 / + 0xa58
    # subobjects: any other object either crashes on the
    # is_default read with a raw AttributeError or, when it
    # spells is_default/call, feeds its own return value into
    # the total unchecked, so a float or bool "contribution"
    # leaks into the (scaled, clamped) pair. Subobject.call
    # already reads its contribution exactly; refuse inputs
    # that are not the modelled subobjects.
    _pinned_constants()
    for sub in (first, second):
        if type(sub) is not Subobject:
            raise ValueError("subobject is not an exact modelled subobject")
        # A deleted slot_fn refuses here, and a deleted
        # contribution on a live slot refuses before the first
        # gated call starts the total; a sentinel slot's
        # contribution stays unread, deleted or not.
        if not sub.is_default:
            _field(sub, "contribution", "subobject")
    # Refuse malformed pass-through arguments before the
    # first gated call runs, not after its contribution has
    # already started the total; when both slots are the
    # sentinel no call fires and the arguments stay unread.
    if not first.is_default or not second.is_default:
        _exact_qword(arg1, "arg1")
        _exact_qword(arg2, "arg2")
    total = 0
    if not first.is_default:
        total = first.call(arg1, arg2)
    if not second.is_default:
        total = (total + second.call(arg1, arg2)) & MASK
    return total


def scaled_total(first, second, field_a68, field_a70, arg1, arg2):
    """The window's full result: (scaled value, clamped total).

    Returns (0, 0) when the total is 0 or when the cap is 0.
    """
    _pinned_constants()
    total = pair_total(first, second, arg1, arg2)
    if total == 0:
        return (0, 0)
    cap = _exact_qword(field_a70, "field_a70")
    if cap == 0:
        return (0, 0)  # field_a68 unread on the zero-cap arm
    clamped = total if total < cap else cap
    scale = _exact_qword(field_a68, "field_a68") // cap
    return ((scale * clamped) & MASK, clamped)
