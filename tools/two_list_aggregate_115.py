"""Model of node #115 two-list aggregate 0x5f13130 and its consumers.

The window sums, over every node of two lists hanging off its
argument object, three per-payload terms: the virtual slot-0x78
results of the subobjects at payload + 0xa50 and payload + 0xa58
(taken as inputs, by contract) and the direct qword at
payload + 0xa00. When the second list is non-empty it subtracts
the same three terms of the distinguished object at object + 0x20.
All arithmetic wraps at 64 bits, as in the window.

Consumers modelled thinly from their own windows:
- threshold check 0x5f13240 (call site 0x5f1327b);
- cache refresh 0x5f13450 (call site 0x5f1345c).
"""

MASK = (1 << 64) - 1


def _require_mask():
    # The wrap mask is the window's own: a rebound or deleted
    # module MASK silently re-wrapped every term/total/threshold
    # comparison at a width the binary never uses (or crashed
    # raw with NameError), so pin it where it is read. Arms that
    # never read it (empty aggregate, seed<=0 threshold, refresh)
    # stay unread, as with the field reads below.
    if type(globals().get("MASK")) is not int or \
            globals().get("MASK") != (1 << 64) - 1:
        raise ValueError("aggregate mask is not the qword mask")


def _exact(name, value, bits=64):
    # Exact int only: an int subclass masks through its own
    # __and__, so its face value is not the qword in the object.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % name)
    return value & ((1 << bits) - 1)


def _signed(value, bits):
    value = _exact("field", value, bits)
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


class Payload:
    """One list node's payload, as the window reads it."""

    def __init__(self, slot_a50, slot_a58, direct):
        self.slot_a50 = slot_a50
        self.slot_a58 = slot_a58
        self.direct = direct


_PAYLOAD_FIELDS = ("slot_a50", "slot_a58", "direct")


def _payload_state(payload):
    # Only the exact stored record is the modelled payload: a
    # __dict__ replaced after construction with a list/str crashed
    # raw on the membership/subscript reads (or substring-matched
    # a field name), a str-subclass key hash-equal to a field name
    # spelled a term nobody stored under that name, and a foreign
    # extra key hid beside the three modelled qwords. A deleted
    # field keeps refusing with ValueError, as before.
    try:
        state = object.__getattribute__(payload, "__dict__")
    except AttributeError:
        state = None
    if type(state) is not dict or \
            {key for key in state if type(key) is str} != \
            set(_PAYLOAD_FIELDS) or len(state) != len(_PAYLOAD_FIELDS):
        raise ValueError("payload is not the exact modelled record")
    return state


def _field(payload, name):
    return _payload_state(payload)[name]


def element_terms(payload):
    """The three terms of one payload, in the window's order."""
    # The terms are read from the modelled payload: a non-Payload
    # crashes on the attribute reads below with a raw
    # AttributeError, an object merely spelling
    # slot_a50/slot_a58/direct is summed as a payload nobody
    # modelled, and a Payload subclass can spell a different term
    # through a property than the qword it was built with.
    if type(payload) is not Payload:
        raise ValueError("payload is not an exact Payload")
    _require_mask()
    state = _payload_state(payload)
    return (_exact("slot_a50", state["slot_a50"])
            + _exact("slot_a58", state["slot_a58"])
            + _exact("direct", state["direct"])) & MASK


def _range(value, name):
    # The ranges are ordered lists of Payload: a generator second
    # list is truthy even when empty, so the distinguished terms
    # were subtracted (or demanded) for an empty range, a dict
    # walked its keys and a string its characters.
    if type(value) not in (list, tuple):
        raise ValueError("%s must be a list or tuple of Payload" % name)
    return value


def aggregate(list1, list2, distinguished=None):
    """The 0x5f13130 total.

    list1/list2 are ordered lists of Payload. distinguished is the
    payload of the object at object + 0x20. When list2 is non-empty
    and distinguished is None, the model raises: the window has no
    null guard there and would fault on the load instead.
    """
    # Refuse a malformed range before any payload is read.
    list1 = _range(list1, "list1")
    list2 = _range(list2, "list2")
    total = 0
    for payload in list1:
        total = (total + element_terms(payload)) & MASK
    for payload in list2:
        total = (total + element_terms(payload)) & MASK
    if list2:
        if distinguished is None:
            raise ValueError(
                "distinguished object required when the second "
                "list is non-empty (the window has no null guard)")
        terms = element_terms(distinguished)
        total = (total - terms) & MASK
    return total


def threshold_check(limit38, seed30, field10, field28, base, total):
    """The 0x5f13240 threshold check on an aggregate total.

    limit38 is the signed 64-bit field at + 0x38, seed30 the
    sign-extended dword at + 0x30, field10/field28 the qwords at
    + 0x10/+ 0x28, base the caller's second argument, total the
    aggregate of the same object. Comparisons are unsigned 64-bit,
    as the window's setae/setb implement them; the limit38 > 0
    test itself is signed.
    """
    # Each arm reads only its own fields: the seed/field qwords stay
    # unread on the positive-limit arm, and field10/field28 (and
    # base/total) stay unread when the seed arm returns False.
    limit38 = _signed(limit38, 64)
    if limit38 > 0:
        _require_mask()
        return ((_exact("base", base) + _exact("total", total)) & MASK) \
            >= (limit38 & MASK)
    seed30 = _signed(seed30, 32)
    if seed30 <= 0:
        return False
    _require_mask()
    return ((_exact("field10", field10)
             + _exact("field28", field28)) & MASK) > (seed30 & MASK)


def refresh(total, list2_nonempty):
    """The 0x5f13450 cache refresh: store the total and the flag."""
    # The stored flag is a bool: bool("false") would cache True
    # for a spelling that names the empty second list.
    if type(list2_nonempty) is not bool:
        raise ValueError("list2_nonempty must be a bool")
    return {"cached_total": _exact("total", total),
            "list2_nonempty": list2_nonempty}
