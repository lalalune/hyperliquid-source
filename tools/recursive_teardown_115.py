"""Python model of node #115's recursive tree teardown 0x5f53f50.

Implements the semantics pinned by
research/work-items/RE-001-recursive-teardown-115: teardown(chain)
walks the +0x10 sibling chain from chain; for each node it first
tears down the chain at node +0x18, then records the operator delete
of the node itself with size 0x30. The binary unrolls the first-child
descent through eight levels before a true recursive self-call, but
the observable delete order is identical to this direct recursive
formulation, which is what the model implements.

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
    # Pointer slots are qwords: an integer spelling reads masked
    # (a wide zero is null); opaque tokens pass through unchanged.
    if isinstance(value, bool):
        raise ValueError("%s is not a pointer value: %r" % (name, value))
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    return value


def _masked_map(mapping, name):
    out = {}
    for key, value in mapping.items():
        masked = _ptr(key, name)
        if masked in out:
            raise ValueError("%s keys collide at %r" % (name, masked))
        out[masked] = value
    return out


def teardown(head, nodes):
    """Delete the tree rooted at the chain ``head``; return delete order."""
    order = []
    seen = set()
    nodes = _masked_map(nodes, "node address")

    def walk(chain):
        node = _ptr(chain, "chain head")
        while node is not None:
            if node in seen:
                raise ValueError("cycle: node %r visited twice" % (node,))
            if node not in nodes:
                raise ValueError("unknown node %r" % (node,))
            seen.add(node)
            entry = nodes[node]
            child = _ptr(entry["child"], "child pointer")
            nxt = _ptr(entry["next"], "next pointer")
            # Child and next are read before the delete, as in the binary.
            if child is not None:
                walk(child)
            order.append(node)
            node = nxt

    walk(head)
    return order
