"""Python model of node #115's element-prepare function 0x5f13310.

Implements the semantics pinned by
research/work-items/RE-001-element-prepare-115: the guard
acquire/release pairing (by contract), the count formula, the
two-array element selection, the per-element zero store at + 0xa88
and prepare callback standing in for 0x5f54ee0 (by contract only),
the holder counter at + 0x10, and the holder ready byte at + 0x00.

A collection is a dict {"field_0x00": int, "first": [element, ...],
"second": [element, ...]}; each element is a dict that the model
annotates with "zeroed_0xa88" and passes (as element + 0xa98, i.e.
the element itself here) to the prepare callback. A holder is a dict
{"counter": int, "ready": 0_or_1}; the guard log records
("acquire", 9) and ("release",) in order.
"""

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _exact(value, name="field"):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value


def _to_signed64(value):
    value = _exact(value) & MASK64
    return value - (1 << 64) if value >= (1 << 63) else value


def _exact_shape(value, kind, name):
    if type(value) is not kind:
        raise ValueError("%s must be an exact %s" % (name, kind.__name__))
    return value


def _field(mapping, name):
    for key in mapping:
        if key == name and type(key) is not str:
            raise ValueError("%s key must be an exact string" % name)
    return mapping[name]


def count_total(collection):
    """The binary's count formula, exactly as written."""
    _exact_shape(collection, dict, "collection")
    second = _exact_shape(_field(collection, "second"), list, "second")
    span = (len(second) * 8) & MASK64
    # The binary subtracts end - begin in 64-bit wrapping arithmetic,
    # then arithmetic-shifts right by 3, then adds field + 0x00.
    shifted = _to_signed64(span) >> 3
    total = (_to_signed64(_field(collection, "field_0x00"))
             + shifted) & MASK64
    return _to_signed64(total)


def element_prepare(holder, collection, prepare, *, guard_log=None):
    """The 0x5f13310 window. Returns the guard log.

    prepare(element) stands in for 0x5f54ee0, called once per element
    with element + 0xa98 after the two zero bytes at element + 0xa88.
    Pass a list as guard_log to observe release if prepare raises.
    Short initial arrays are rejected before changing any elements.
    These input checks are model preconditions. The native loop only
    tests whether the incremented index equals the saved count.
    """
    _exact_shape(holder, dict, "holder")
    total = count_total(collection)
    if total < 0:
        raise ValueError("negative total exceeds the model's array bounds")
    if total:
        first = _exact_shape(_field(collection, "first"), list, "first")
        second = _exact_shape(_field(collection, "second"), list, "second")
        if len(first) < min(total, 8):
            raise IndexError("first array index out of range")
        if len(second) < max(0, total - 8):
            raise IndexError("second array index out of range")
        if "counter" not in holder:
            raise ValueError("holder must carry an integer counter")
        _exact(_field(holder, "counter"), "counter")
        if not callable(prepare):
            raise ValueError("prepare must be callable")
        for index in range(total):
            element = first[index] if index < 8 else second[index - 8]
            _exact_shape(element, dict, "element")

    if guard_log is None:
        guard_log = []
    _exact_shape(guard_log, list, "guard_log")
    guard_log.append(("acquire", 9))
    try:
        for index in range(total):
            # R12 holds the count. The array bases at +0x48/+0x50
            # are loaded afresh after each callback.
            if index < 8:
                element = _field(collection, "first")[index]
            else:
                element = _field(collection, "second")[index - 8]
            _exact_shape(element, dict, "element")
            element["zeroed_0xa88"] = True
            prepare(element)
            # The counter is a dword store: re-validate it
            # after the callback, so a callback mutating it
            # to a bool/float refuses instead of aliasing 1.
            holder["counter"] = (_exact(holder["counter"],
                                         "counter") + 1) & MASK32
        holder["ready"] = 1
    finally:
        # Normal call at 0x5f133a7 or cleanup via 0x5f133ce.
        guard_log.append(("release",))
    return guard_log
