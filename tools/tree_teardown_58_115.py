"""Model of the node #115 0x58-byte tree teardown at 0x5d4d250.

The routine destroys a whole sibling chain of 0x58-byte nodes.
Each node carries three fields this routine reads:

* ``next`` -- the +0x10 successor in the same sibling chain,
* ``child`` -- the +0x18 first child (head of the child chain),
* ``nested`` -- the +0x38 pointer to a 0x48-byte tree root, torn
  down by the 0x5d4cba0 teardown (open PR #2453's component,
  referenced here, not re-claimed), or None.

Fields the routine never reads (+0x00, +0x08, +0x40..+0x57)
carry no semantics in this model.

Observable order, per node, in chain order: destroy the node's
whole child chain first, then tear down its nested tree, then
delete the node itself with size 0x58. The binary unrolls the
first six child-chain levels inline and recurses (site
0x5d4d2e8) for deeper levels; the observable order is the same
post-order either way. The model walks with an explicit stack
instead of Python recursion, so child-chain depth is bounded by
the heap, not Python's recursion limit (the binary descends on
its native stack), as in the sibling teardown models. A null
head destroys nothing. The binary has no cycle guard; the model
raises on a revisited node instead of looping, and cyclic
behavior is not claimed.

Shapes are read exactly: a pointer spelling is None or an exact
int at qword width (bool and int subclasses are refused, so a
subclass ``__and__`` cannot spell a dangling pointer as null or
a null as dangling), every node is an exact Node58 whose slots
are snapshotted once from a plain dict, and the whole tree is
validated before any event is appended, so a malformed node
after a valid prefix is refused with nothing emitted.
"""

import numbers

_NODE_SIZE = 0x58
_MASK64 = (1 << 64) - 1


def _is_null_pointer(value, name):
    """True for a null pointer spelling: None or a qword zero.

    The next/child/nested fields are qword pointers, so 0 and
    1 << 64 are the null pointer; a bool or any other int
    subclass is not a pointer spelling and is refused (its
    ``__and__`` could report a different qword than it spells).
    Node objects and nested identities are non-null.
    """
    if value is None:
        return True
    if isinstance(value, int):
        if type(value) is not int:
            raise ValueError(
                "%s pointer must be an exact integer" % name)
        return value & _MASK64 == 0
    if isinstance(value, numbers.Number):
        # Float/Decimal/Fraction/complex spellings compare or
        # hash equal to a qword (0.0/Decimal(0)/Fraction(0)/0j
        # equal the null pointer) yet read as a live nested
        # tree here, unlike a refused bool spelling.
        raise ValueError(
            "%s pointer must be an exact integer" % name)
    return False


def _snapshot(node):
    """Snapshot one node's slots exactly once, or refuse it."""
    if type(node) is not Node58:
        raise ValueError("node must be an exact Node58")
    slots = node.__dict__
    if type(slots) is not dict or set(slots) != {
            "name", "child", "next", "nested"} or any(
            type(key) is not str for key in slots):
        raise ValueError("node slots are not an exact plain dict")
    try:
        return (slots["name"], slots["child"], slots["next"],
                slots["nested"])
    except KeyError:
        raise ValueError("node is missing a slot")


class Node58:
    """One 0x58-byte tree node in the model."""

    def __init__(self, name, child=None, next=None, nested=None):
        self.name = name
        self.child = child
        self.next = next
        self.nested = nested


def destroy(head, events=None):
    """Destroy the sibling chain starting at ``head``.

    Appends (``"nested"``, name) when a node's nested tree is
    torn down and (``"delete"``, name, 0x58) when a node is
    deleted, in the binary's observable order. Returns the
    event list. Raises ValueError on a revisited node or a
    malformed shape, with nothing appended in either case: the
    whole tree is validated and its events snapshotted before
    the first append.
    """
    if events is None:
        events = []
    elif type(events) is not list:
        raise ValueError("events must be a plain list")
    collected = []
    if not _is_null_pointer(head, "head"):
        _destroy_chain(head, collected, set())
    events.extend(collected)
    return events


def _destroy_chain(head, events, seen):
    # Explicit stack of ("visit", node) chain entries and
    # ("emit", name, nested) node teardowns, so a child chain
    # deeper than Python's recursion limit still destroys in
    # the recursive formulation's order exactly: the whole
    # child chain, then the nested tree, then the node, then
    # its sibling. Nodes are marked seen at visit time, as in
    # the recursive walk, so a cycle through child or next is
    # refused before any event is appended by destroy().
    stack = [("visit", head)]
    while stack:
        task = stack.pop()
        if task[0] == "emit":
            _, name, nested = task
            if not _is_null_pointer(nested, "nested"):
                events.append(("nested", name))
            events.append(("delete", name, _NODE_SIZE))
            continue
        node = task[1]
        if _is_null_pointer(node, "next"):
            continue
        if type(node) is int:
            raise ValueError("dangling node pointer")
        name, child, next_node, nested = _snapshot(node)
        if id(node) in seen:
            raise ValueError("cycle: node revisited")
        seen.add(id(node))
        # Sibling runs last, this node's emit before it, and
        # the child chain first (stack is last-in, first-out).
        stack.append(("visit", next_node))
        stack.append(("emit", name, nested))
        if not _is_null_pointer(child, "child"):
            stack.append(("visit", child))
