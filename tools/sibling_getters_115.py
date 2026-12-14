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
    if isinstance(value, (bool, float)) or (
            isinstance(value, int) and type(value) is not int):
        raise ValueError("%s is not a pointer value: %r" % (name, value))
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    return value


def _masked_map(mapping, name):
    if type(mapping) is not dict:
        raise ValueError("%s is not a map: %r" % (name, mapping))
    out = {}
    for key, value in mapping.items():
        masked = _ptr(key, name)
        if masked in out:
            raise ValueError("%s keys collide at %r" % (name, masked))
        out[masked] = value
    return out



def _exact_qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value & MASK64


def field_load(record):
    """The 0x5f13420 window: the qword at argument + 0x18."""
    if type(record) is not dict:
        raise ValueError("record is not an object: %r" % (record,))
    return _exact_qword(record["field_0x18"], "field_0x18")


def list_sum(header, nodes, per_element):
    """The 0x5f133e0 window. Returns the wrapping 64-bit sum.

    per_element(payload) stands in for 0x5f0e2d0, called once per node
    with the node's payload pointer; its return is added into the sum.
    """
    nodes = _masked_map(nodes, "node address")
    if type(header) is not dict:
        raise ValueError("header is not an object: %r" % (header,))
    payloads = []
    node = _ptr(header["first"], "first")
    steps = 0
    while node != HEADER:
        if node is None or steps > len(nodes):
            raise ValueError("list walk never reaches its header")
        entry = nodes[node]
        if type(entry) is not dict:
            raise ValueError("node entry is not an object: %r" % (entry,))
        payloads.append(_ptr(entry["payload"], "payload"))
        node = _ptr(entry["next"], "next")
        steps += 1
    if payloads and not callable(per_element):
        raise ValueError(
            "per_element is not callable: %r" % (per_element,))
    total = 0
    for payload in payloads:
        total = (total + _exact_qword(per_element(payload),
                                      "per-element result")) & MASK64
    return total


def getter_list_sum(base, header, nodes, per_element):
    """The 0x5eeb490 getter: (stored_value, return_value)."""
    base = _exact_qword(base, "base")
    return (list_sum(header, nodes, per_element) + base) & MASK64, 1


def getter_field(base, record):
    """The 0x5eeb4d0 getter: (stored_value, return_value)."""
    base = _exact_qword(base, "base")
    return (field_load(record) + base) & MASK64, 1
