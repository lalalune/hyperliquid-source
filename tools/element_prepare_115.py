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
        raise ValueError("%s is not an exact integer" % name)
    return value


def _exact_dict(value, name):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _exact_list(value, name):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % name)
    return value


def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript would read the arrays/field/counter from a field
    # stored under a key that is not the field name. Only an exact
    # str key spells the field; a missing one keeps KeyError, and
    # fields on unread arms stay unread.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def _check_store_key(record, name):
    # A pre-existing respelled key would keep the zeroed/counter/ready
    # store under that spelling (the exact-key store lands in the same
    # slot), including when prepare respells it while it runs.
    if any(key == name and type(key) is not str for key in record):
        raise ValueError("%s key is not an exact str" % name)


def _to_signed64(value):
    value = _exact(value) & MASK64
    return value - (1 << 64) if value >= (1 << 63) else value


def count_total(collection):
    """The binary's count formula, exactly as written."""
    _exact_dict(collection, "collection")
    span = (len(_exact_list(_field(collection, "second"), "second array")) * 8) & MASK64
    # The binary subtracts end - begin in 64-bit wrapping arithmetic,
    # then arithmetic-shifts right by 3, then adds field + 0x00.
    shifted = _to_signed64(span) >> 3
    total = (_to_signed64(_field(collection, "field_0x00")) + shifted) & MASK64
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
    _exact_dict(holder, "holder")
    _exact_dict(collection, "collection")
    if guard_log is not None:
        _exact_list(guard_log, "guard log")
    # count_total reads second/field_0x00; the first array is read
    # only when the walk visits it, so a zero total needs no first
    # array at all.
    total = count_total(collection)
    if total < 0:
        raise ValueError("negative total exceeds the model's array bounds")
    if total:
        if len(_exact_list(_field(collection, "first"),
                           "first array")) < min(total, 8):
            raise IndexError("first array index out of range")
        if len(_field(collection, "second")) < max(0, total - 8):
            raise IndexError("second array index out of range")
        counter = _field(holder, "counter") \
            if any(key == "counter" for key in holder) else None
        # Exact int only, checked before the guard acquire: an int
        # subclass passes isinstance here but the loop's _exact
        # store refuses it only after the first element is zeroed
        # and prepare has run, leaving a partial window behind.
        if type(counter) is not int:
            raise ValueError("holder must carry an integer counter")
        if not callable(prepare):
            raise ValueError("prepare must be callable")
        # Every element the walk will visit is an exact dict,
        # checked before the guard is acquired so a malformed
        # later element leaves no earlier element zeroed/prepared.
        # The zeroed store key is checked here too: a respelled
        # key on a later element otherwise refuses only after
        # every earlier element was zeroed, prepared and counted.
        seen_elements = set()
        for index in range(total):
            element = (_field(collection, "first")[index] if index < 8
                       else _field(collection, "second")[index - 8])
            _exact_dict(element, "element")
            _check_store_key(element, "zeroed_0xa88")
            # The two arrays hold distinct inline elements: the
            # same dict in two visited slots would be zeroed,
            # prepared and counted twice for one element.
            if id(element) in seen_elements:
                raise ValueError("element visited more than once")
            seen_elements.add(id(element))

    # The ready store always runs, so its store key is checked
    # before the guard too: a respelled ready key otherwise
    # refuses only after the whole walk was zeroed/prepared.
    _check_store_key(holder, "ready")

    if guard_log is None:
        guard_log = []
    guard_log.append(("acquire", 9))
    prepared_elements = set()
    try:
        for index in range(total):
            # R12 holds the count. The array bases at +0x48/+0x50
            # are loaded afresh after each callback.
            # Bases are loaded afresh after each callback, so
            # re-validate the shape the callback may have swapped.
            _exact_list(_field(collection, "first"), "first array")
            _exact_list(_field(collection, "second"), "second array")
            # The callback may also have shrunk an array: refuse
            # with the preflight bounds error instead of dying
            # raw on the subscript below.
            if index < 8:
                if index >= len(_field(collection, "first")):
                    raise IndexError("first array index out of range")
                element = _field(collection, "first")[index]
            else:
                if index - 8 >= len(_field(collection, "second")):
                    raise IndexError("second array index out of range")
                element = _field(collection, "second")[index - 8]
            _exact_dict(element, "element")
            _check_store_key(element, "zeroed_0xa88")
            # Bases reload after each callback, so a swapped-in
            # array can also re-present an already-prepared
            # element; refuse before zeroing/preparing it again.
            if id(element) in prepared_elements:
                raise ValueError("element visited more than once")
            prepared_elements.add(id(element))
            element["zeroed_0xa88"] = True
            prepare(element)
            # The zero store is re-checked after the callback, as
            # the counter store below is: prepare respelling
            # zeroed_0xa88 under a str-subclass key otherwise
            # leaves the zero mark under a key that is not the
            # documented field name, and the walk still reports
            # success.
            _check_store_key(element, "zeroed_0xa88")
            # The key-spelling check alone let prepare delete
            # the zero mark or flip it back to False/1 and still
            # report success with the counter incremented and
            # ready set, although the +0xa88 zero store the
            # window exists to make is no longer recorded.
            if not any(type(key) is str and key == "zeroed_0xa88"
                       for key in element) \
                    or element["zeroed_0xa88"] is not True:
                raise ValueError("prepare undid the zeroed_0xa88 store")
            # The counter is a dword store: re-validate it
            # after the callback, so a callback mutating it
            # to a bool/float refuses instead of aliasing 1.
            _check_store_key(holder, "counter")
            # A prepare deleting the counter crashed raw with
            # KeyError after the element was zeroed/prepared,
            # unlike the respelled-counter refusal above.
            if not any(type(key) is str and key == "counter"
                       for key in holder):
                raise ValueError("prepare deleted the holder counter")
            holder["counter"] = (_exact(_field(holder, "counter"),
                                         "counter") + 1) & MASK32
        _check_store_key(holder, "ready")
        holder["ready"] = 1
    finally:
        # Normal call at 0x5f133a7 or cleanup via 0x5f133ce.
        guard_log.append(("release",))
    return guard_log
