"""Python model of node #115's sibling getters 0x5eeb490/0x5eeb4d0.

Implements the semantics pinned by
research/work-items/RE-001-sibling-getters-115: the header-terminated
list walk at 0x5f133e0 with a per-element callback standing in for
0x5f0e2d0 (by contract only), the field load at 0x5f13420, and the two
sibling getters that add the shared base qword at (inner + 0x8e8) +
0xcd0 to the computed value, store it to *out, and return 1.

A list is a header dict {"first": node_id_or_"HEADER"} plus a nodes
dict mapping each node id to {"payload": value, "next":
node_id_or_"HEADER"}. The walk follows exactly the binary's rule: it
ends when a next pointer equals the header itself, and a chain that
never reaches the header raises instead of looping forever.
"""

MASK64 = (1 << 64) - 1
HEADER = "HEADER"



def _ptr(value, name="pointer"):
    # Pointer slots are qwords: an integer spelling reads masked
    # (a wide zero is null); opaque tokens pass through unchanged.
    if isinstance(value, bool):
        raise ValueError("%s is not a pointer value" % name)
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    # Opaque tokens are exact text (the HEADER sentinel and node
    # ids): an object whose __eq__ answers True to everything
    # compared equal to HEADER and ended the walk before any
    # node was summed, and a str subclass could do the same.
    if value is None or type(value) is str:
        return value
    raise ValueError("%s is not a pointer value" % name)


def _exact_dict(value, name, allowed=None):
    # Header/nodes/entry/record are documented plain dicts: a dict
    # subclass can answer first/payload/next/field differently from
    # what it holds, fabricating a walk the binary never linked.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    if allowed is not None and any(
            type(key) is not str or key not in allowed for key in value):
        raise ValueError("%s carries undocumented keys" % name)
    return value


def _masked_map(mapping, name):
    _exact_dict(mapping, name)
    out = {}
    for key, value in mapping.items():
        masked = _ptr(key, name)
        if masked in out:
            raise ValueError("%s keys collide at %r" % (name, masked))
        out[masked] = value
    return out



def _field(mapping, key, name):
    # A missing documented field is a modelling gap, refused
    # with ValueError like every other malformed operand here
    # (and like a link naming no stored node), not a raw
    # KeyError leaking the dict representation.
    try:
        return mapping[key]
    except KeyError:
        raise ValueError(
            "%s is missing field %r" % (name, key)) from None


def _exact_qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % name)
    return value & MASK64


def _pinned(name, expected):
    # MASK64 is the qword width the field load, pointer slots and getter
    # sums wrap at, and HEADER the sentinel the list walk ends on:
    # rebound or deleted, another width or sentinel passed as the
    # recorded getters.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK64', 0xffffffffffffffff)
    _pinned('HEADER', 'HEADER')

def field_load(record):
    """The 0x5f13420 window: the qword at argument + 0x18."""
    _pinned_constants()
    _exact_dict(record, "record", {"field_0x18"})
    return _exact_qword(_field(record, "field_0x18", "record"),
                        "field_0x18")


def list_sum(header, nodes, per_element):
    """The 0x5f133e0 window. Returns the wrapping 64-bit sum.

    per_element(payload) stands in for 0x5f0e2d0, called once per node
    with the node's payload pointer; its return is added into the sum.
    """
    _pinned_constants()
    nodes = _masked_map(nodes, "node address")
    _exact_dict(header, "header", {"first"})
    total = 0
    node = _ptr(_field(header, "first", "header"), "first")
    steps = 0
    while node != HEADER:
        if node is None or steps > len(nodes):
            raise ValueError("list walk never reaches its header")
        # A link naming no stored node is a walk that never
        # reaches its header: refuse it like the null and
        # overlong walks instead of crashing raw with KeyError.
        if node not in nodes:
            raise ValueError("list walk never reaches its header")
        entry = _exact_dict(nodes[node], "node entry",
                            {"payload", "next"})
        # Read both documented fields before invoking the
        # per-element callee: an entry missing "next" must
        # refuse without the callee observing a node the walk
        # cannot leave.
        payload = _ptr(_field(entry, "payload", "node entry"),
                       "payload")
        next_node = _ptr(_field(entry, "next", "node entry"),
                         "next")
        if not callable(per_element):
            raise ValueError("per_element must be callable")
        total = (total + _exact_qword(per_element(payload),
                                      "per-element result")) & MASK64
        node = next_node
        steps += 1
    return total


def getter_list_sum(base, header, nodes, per_element):
    """The 0x5eeb490 getter: (stored_value, return_value)."""
    _pinned_constants()
    return (list_sum(header, nodes, per_element)
            + _exact_qword(base, "base")) & MASK64, 1


def getter_field(base, record):
    """The 0x5eeb4d0 getter: (stored_value, return_value)."""
    _pinned_constants()
    return (field_load(record) + _exact_qword(base, "base")) & MASK64, 1
