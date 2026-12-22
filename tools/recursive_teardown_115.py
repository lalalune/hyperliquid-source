"""Python model of node #115's recursive tree teardown 0x5f53f50.

Implements the semantics pinned by
research/work-items/RE-001-recursive-teardown-115: teardown(chain)
walks the +0x10 sibling chain from chain; for each node it first
tears down the chain at node +0x18, then records the operator delete
of the node itself with size 0x30. The binary unrolls the first-child
descent through eight levels before a true recursive self-call, but
the observable delete order is identical to a direct recursive
formulation. The model walks with an explicit stack instead, so
child-chain depth is bounded by the heap, not Python's recursion
limit (the binary likewise descends on its native stack).

A node is a dict with keys:

- "next": the id of the next sibling (+0x10), or None
- "child": the id of the head of the child chain (+0x18), or None

Nodes live in a mapping from id to node dict. ``teardown`` returns
the list of deleted ids in execution order. A null head deletes
nothing, matching the binary's entry null check.

Model-side guards (not binary behavior, stated explicitly): the
binary has no cycle check and would loop on a cyclic chain, and it
would fault on a dangling pointer. The model raises ValueError on a
revisited node or an unknown id so the Python model always
terminates; tests pin both guards.
"""

MASK64 = (1 << 64) - 1


def _ptr(value, name="pointer"):
    # Pointer slots are qwords: an exact-integer spelling reads masked
    # (a wide zero is null); an exact-string token passes through
    # unchanged. Anything else is refused rather than read blind: a
    # float spelling would alias the integer address it equals, an
    # int subclass would be masked through its own __and__ (a dangling
    # pointer could report qword zero and be skipped as null), and an
    # unhashable spelling would die with TypeError mid-walk. A
    # string token is emitted verbatim in the delete order, so a
    # lone surrogate (U+D800..U+DFFF) would yield an order that
    # cannot be encoded/rendered; refuse it like other spellings.
    if value is None:
        return value
    if type(value) is str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError(
                "%s is not a pointer value: %r" % (name, value))
        return value
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    raise ValueError("%s is not a pointer value: %r" % (name, value))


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


def _entry_slots(entry, node):
    # A node entry is a plain dict carrying exactly the next/child
    # slots under exact-string keys; read each slot exactly once.
    if type(entry) is not dict or set(entry) != {"next", "child"} or any(
            type(key) is not str for key in entry):
        raise ValueError("node %r is not an exact map: %r" % (node, entry))
    return entry["child"], entry["next"]


def teardown(head, nodes):
    """Delete the tree rooted at the chain ``head``; return delete order."""
    order = []
    seen = set()
    nodes = _masked_map(nodes, "node address")

    # Explicit stack of ("node", id) visits and ("emit", id) deletes,
    # so a deep child chain cannot exhaust Python's recursion limit.
    # Children are pushed last so they run first, then the node's own
    # delete, then its sibling -- the recursive order exactly.
    stack = [("head", head)]
    while stack:
        kind, value = stack.pop()
        if kind == "emit":
            order.append(value)
            continue
        node = _ptr(value, "chain head") if kind == "head" else value
        if node is None:
            continue
        if node in seen:
            raise ValueError("cycle: node %r visited twice" % (node,))
        if node not in nodes:
            raise ValueError("unknown node %r" % (node,))
        seen.add(node)
        child_raw, next_raw = _entry_slots(nodes[node], node)
        child = _ptr(child_raw, "child pointer")
        nxt = _ptr(next_raw, "next pointer")
        # Child and next are read before the delete, as in the binary.
        if nxt is not None:
            stack.append(("node", nxt))
        stack.append(("emit", node))
        if child is not None:
            stack.append(("node", child))
    return order
