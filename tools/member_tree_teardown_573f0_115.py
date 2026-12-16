"""Python model of node #115 routine 0x5d573f0 (RE-001 member-tree teardown).

The routine takes a tree root in rdi and destroys the tree post-order:
for each node in the +0x10 sibling chain, its +0x18 subtree is destroyed
first, then the node itself, then the next sibling. Each node's teardown,
in order, is: call 0x5d35c30 with node+0x40 (call-shape only), dispose
the +0x20 string, sized-delete the node with size 0x58.

The string-disposal idiom depends on the node's level inside one
invocation frame: levels 0-4 use the manual short-form check (nothing
freed when the data pointer equals node+0x30, otherwise a sized delete
of (pointer, capacity + 1)); levels 5-8 use the _M_dispose PLT. The
self-recursion at 0x5d57489 restarts the frame, so a node at absolute
depth d uses the idiom of frame level d mod 9.

Nodes are dicts: {"next": id or None, "child": id or None,
"string": (text, heap_capacity or None)} where heap_capacity None means
the string is in short form. teardown returns the operation list; the
binary keeps no visited set, so a cyclic graph raises instead of
looping (the binary would not terminate either).
"""

MEMBER_CALL = 0x5D35C30
NODE_SIZE = 0x58
FRAME_LEVELS = 9
MANUAL_LEVELS = 5
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read the string capacity field at native qword width."""
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _idiom(depth):
    """String-disposal idiom for a node at absolute depth `depth`."""
    return "manual" if (depth % FRAME_LEVELS) < MANUAL_LEVELS else "m_dispose"


def _dispose_string(node_id, string, depth):
    if type(string) is not tuple or len(string) != 2:
        raise ValueError("string is not a pair: %r" % (string,))
    text, heap_cap = string
    if _idiom(depth) == "manual":
        if heap_cap is None:
            return ("dispose_string", node_id, "manual", "short")
        return ("dispose_string", node_id, "manual", "sized",
                (_qword("capacity", heap_cap) + 1) & MASK64)
    return ("dispose_string", node_id, "m_dispose")


def _destroy_node(node_id, node, depth, ops):
    ops.append(("member_call", node_id, MEMBER_CALL))
    ops.append(_dispose_string(node_id, node["string"], depth))
    ops.append(("free_node", node_id, NODE_SIZE))


def _destroy_chain(head_id, nodes, depth, ops, seen):
    """Destroy a +0x10 sibling chain at absolute depth `depth`.

    Explicit work stack instead of recursion: a deep child chain is a
    well-formed tree, but one Python frame per level raised
    RecursionError once the chain passed the interpreter limit, even
    though the sibling walk was already iterative. Stack entries are
    ("chain", head_id, depth) and ("node", node_id, node, depth);
    pushing next-sibling, then destroy, then child preserves the
    post-order (child subtree, node, next sibling) and defers sibling
    validation until after the subtree, as the recursion did.
    """
    stack = [("chain", head_id, depth)]
    while stack:
        entry = stack.pop()
        if entry[0] == "node":
            _destroy_node(entry[1], entry[2], entry[3], ops)
            continue
        cur, cur_depth = entry[1], entry[2]
        while cur is not None:
            try:
                known = cur in nodes
            except TypeError:
                raise ValueError("node id is not hashable: %r" % (cur,))
            if cur in seen:
                raise ValueError(f"cyclic or shared graph at node {cur!r}")
            if not known:
                raise ValueError("missing node %r" % (cur,))
            node = nodes[cur]
            if type(node) is not dict or set(node) != {"next", "child",
                                                       "string"} or any(
                    type(key) is not str for key in node):
                raise ValueError("node is not an exact map: %r" % (node,))
            seen.add(cur)
            if node["child"] is not None:
                stack.append(("chain", node["next"], cur_depth))
                stack.append(("node", cur, node, cur_depth))
                stack.append(("chain", node["child"], cur_depth + 1))
                break
            _destroy_node(cur, node, cur_depth, ops)
            cur = node["next"]


def teardown(root_id, nodes):
    """Destroy the tree rooted at `root_id`; return the operation list."""
    ops = []
    if type(nodes) is not dict:
        raise ValueError("nodes is not a map: %r" % (nodes,))
    if root_id is None:
        return ops
    _destroy_chain(root_id, nodes, 0, ops, set())
    return ops
