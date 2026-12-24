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
the string is in short form. The root and the +0x10/+0x18 links are
pointer qwords, read as in the recursive-teardown sibling model
(0x5f53f50): an exact-integer spelling is masked to 64 bits (a wide
zero is the null link), an exact-string token passes through, and
anything else (bool, float, int subclass) is refused rather than
aliasing the address it equals. Node-map keys are read the same way.
teardown returns the operation list; the binary keeps no visited set, so a cyclic graph raises instead of
looping (the binary would not terminate either). The walk uses an
explicit stack instead of Python recursion, so child-chain depth is
bounded by the heap, not Python's recursion limit (the binary
descends on its native stack, restarting the frame every 9 levels),
as in the recursive-teardown sibling model.
"""

MEMBER_CALL = 0x5D35C30
NODE_SIZE = 0x58
FRAME_LEVELS = 9
MANUAL_LEVELS = 5
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read the string capacity field at native qword width."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _ptr(value, name="pointer"):
    # Pointer slots are qwords: an exact-integer spelling reads masked
    # (a wide zero is null); an exact-string token passes through
    # unchanged. Anything else is refused rather than read blind: a
    # bool/float spelling would alias the integer address it equals,
    # and an int subclass would be masked through its own __and__ (a
    # dangling pointer could report qword zero and be skipped as
    # null). Same reading as recursive_teardown_115 (0x5f53f50).
    if value is None or type(value) is str:
        return value
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    raise ValueError("%s is not a pointer value" % name)


def _masked_map(mapping):
    if type(mapping) is not dict:
        raise ValueError("nodes is not a map")
    out = {}
    for key, value in mapping.items():
        masked = _ptr(key, "node address")
        if masked in out:
            raise ValueError("nodes keys collide at %r" % (masked,))
        out[masked] = value
    return out


def _idiom(depth):
    """String-disposal idiom for a node at absolute depth `depth`."""
    return "manual" if (depth % FRAME_LEVELS) < MANUAL_LEVELS else "m_dispose"


def _dispose_string(node_id, string, depth):
    if type(string) is not tuple or len(string) != 2:
        raise ValueError("string is not a pair")
    text, heap_cap = string
    # The pair's first slot is the modelled string text: only an
    # exact str spells it. A bool/int/bytes/None or str-subclass
    # spelling was accepted and disposed as if it were the text.
    if type(text) is not str:
        raise ValueError("string text is not exact text")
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


def _destroy_chain(head_id, nodes, ops, seen):
    """Destroy the tree at `head_id` (absolute depth 0), post-order.

    Explicit stack of ("chain", head, depth) visits and
    ("destroy", node_id, node, depth) teardowns, so a deep child
    chain cannot exhaust Python's recursion limit. A node's
    destroy task is pushed before its child chain (children run
    first) and only then queues the next sibling chain, which is
    the recursive formulation's order exactly: child subtree,
    node, next sibling. Node shape/seen checks happen when a
    chain head is visited and the string is read in the destroy
    task, as before.
    """
    stack = [("chain", head_id, 0, "chain head")]
    while stack:
        task = stack.pop()
        if task[0] == "destroy":
            _, cur, node, depth = task
            _destroy_node(cur, node, depth, ops)
            stack.append(("chain", node["next"], depth, "next pointer"))
            continue
        _, head, depth, name = task
        cur = _ptr(head, name)
        if cur is None:
            continue
        if cur in seen:
            raise ValueError(f"cyclic or shared graph at node {cur!r}")
        if cur not in nodes:
            raise ValueError("missing node %r" % (cur,))
        node = nodes[cur]
        if type(node) is not dict or set(node) != {"next", "child",
                                                   "string"} or any(
                type(key) is not str for key in node):
            raise ValueError("node is not an exact map")
        seen.add(cur)
        child = _ptr(node["child"], "child pointer")
        stack.append(("destroy", cur, node, depth))
        if child is not None:
            stack.append(("chain", child, depth + 1, "chain head"))


def _pinned(name, expected):
    # MEMBER_CALL is the 0x5d35c30 call routine 0x5d573f0 makes on
    # node+0x40, NODE_SIZE the 0x58 sized-delete size,
    # FRAME_LEVELS/MANUAL_LEVELS the 9-level frame whose first 5 levels
    # use the manual string idiom, and MASK64 the qword width pointers
    # and capacities wrap at: rebound or deleted, another call, size or
    # idiom boundary passed as the recorded teardown.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MEMBER_CALL', 0x5d35c30)
    _pinned('NODE_SIZE', 0x58)
    _pinned('FRAME_LEVELS', 0x9)
    _pinned('MANUAL_LEVELS', 0x5)
    _pinned('MASK64', 0xffffffffffffffff)

def teardown(root_id, nodes):
    """Destroy the tree rooted at `root_id`; return the operation list."""
    _pinned_constants()
    ops = []
    nodes = _masked_map(nodes)
    if _ptr(root_id, "chain head") is None:
        return ops
    _destroy_chain(root_id, nodes, ops, set())
    return ops
