"""Python model of node #115's recursive list-tree teardown at 0x5d4c8d0.

RE-001 work item: research/work-items/RE-001-list-tree-teardown-115/.
The routine takes one list head in rdi and returns void. Each node
is 0x30 bytes with two pointers the routine reads: +0x10 (next
sibling) and +0x18 (child list head). Nothing else in a node is
read, and nothing is written by the routine itself: every effect
is a call to operator delete (PLT 0x63f0d80, ``_ZdlPvm``) with
``(node, 0x30)``.

Destruction order, stated literally: for a list head, walk the
+0x10 chain in order; for each node, first destroy the whole
list at its +0x18 (each element of that list in the same
post-order), then delete the node itself, then move to the
node's +0x10 successor (loaded before the delete, so the chain
survives the free). A null head returns at once with no delete.
The binary inlines this loop for the first eight child levels
and recurses into itself (site 0x5d4c961) once the +0x18 chain
runs deeper than that; the recursion is an implementation
detail of the same order, not a different rule.

A node dict must carry exactly ``next`` and ``child``; a missing
node, a missing or extra field, a node revisited while it is still being
destroyed (a cycle), or a node deleted twice raises ValueError
instead of being silently modelled.
"""

MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _require(mapping, key):
    if type(mapping) is not dict or key not in mapping:
        raise ValueError("missing field %r" % (key,))
    return mapping[key]


def destroy_list(head, nodes, _active=None, _deleted=None, _deletes=None):
    """Destroy the +0x10 list headed by ``head``.

    ``nodes`` maps a node address to ``{"next": ..., "child": ...}``.
    Returns the ordered list of ``(node_address, 0x30)`` deletes.
    """
    if _active is None:
        _active = set()
        _deleted = set()
        _deletes = []
    # Explicit stack instead of recursion: the binary inlines eight
    # child levels and then recurses, so nesting depth is bounded by
    # the native stack, not by a small constant -- but a recursive
    # model dies with RecursionError on a child chain a few hundred
    # levels deep, well inside what the routine itself destroys.
    # ("list", addr) walks the list at addr; ("finish", addr) runs
    # after addr's child list, deleting addr before its sibling.
    head = _qword("head", head)
    # Node addresses are qwords: a True/1.0 key hash-equals
    # address 1 without being it, so the address map is read
    # through its exact-integer keys only. A null head reads
    # no map at all, and unread keys stay unread.
    index = {}
    if head != 0:
        if type(nodes) is not dict:
            raise ValueError("missing field %r" % (head,))
        index = {key: value for key, value in nodes.items()
                 if type(key) is int}
    # Validate the whole reachable tree before the first
    # delete: a malformed/cyclic/missing later node refused
    # only after earlier siblings had already been deleted
    # internally, and the exception carried none of those
    # deletes, so the caller could not tell what was freed.
    _v_active, _v_deleted = set(_active), set(_deleted)
    _v_stack = [("list", head)]
    while _v_stack:
        _op, _addr = _v_stack.pop()
        if _op == "finish":
            _v_active.discard(_addr)
            _v_deleted.add(_addr)
            continue
        if _addr == 0:
            continue
        if _addr in _v_active:
            raise ValueError("list-tree cycle through %#x" % _addr)
        if _addr in _v_deleted:
            raise ValueError("list-tree revisits deleted %#x" % _addr)
        if _addr not in index:
            raise ValueError("missing field %r" % (_addr,))
        _node = index[_addr]
        if type(_node) is not dict or set(_node) != {"next", "child"} \
                or any(type(key) is not str for key in _node):
            raise ValueError(
                "node is not an exact next/child map: %r" % (_node,))
        _nxt = _qword("next", _require(_node, "next"))
        _child = _qword("child", _require(_node, "child"))
        _v_active.add(_addr)
        _v_stack.append(("list", _nxt))
        _v_stack.append(("finish", _addr))
        _v_stack.append(("list", _child))
    stack = [("list", head)]
    while stack:
        op, node_addr = stack.pop()
        if op == "finish":
            _active.discard(node_addr)
            _deletes.append((node_addr, 0x30))
            _deleted.add(node_addr)
            continue
        if node_addr == 0:
            continue
        if node_addr in _active:
            raise ValueError("list-tree cycle through %#x" % node_addr)
        if node_addr in _deleted:
            raise ValueError("list-tree revisits deleted %#x" % node_addr)
        if node_addr not in index:
            raise ValueError("missing field %r" % (node_addr,))
        node = index[node_addr]
        # Node fields are exactly the two pointers read (+0x10,
        # +0x18): an extra field models state the routine never
        # reads, and a str-subclass key hash-equals "next"/"child"
        # without being the exact field name.
        if type(node) is not dict or set(node) != {"next", "child"} \
                or any(type(key) is not str for key in node):
            raise ValueError(
                "node is not an exact next/child map: %r" % (node,))
        nxt = _qword("next", _require(node, "next"))
        child = _qword("child", _require(node, "child"))
        _active.add(node_addr)
        stack.append(("list", nxt))
        stack.append(("finish", node_addr))
        stack.append(("list", child))
    return _deletes
