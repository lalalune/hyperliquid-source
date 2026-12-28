"""Python model of the node #115 0x60-byte two-string tree clone
at 0x5d4d050 (RE-001 work item RE-001-tree-clone-60-115).

The binary routine takes a source node pointer and a link value and
returns a fresh root node. It clones the source node and its whole
+0x10 sibling chain: one fresh 0x60-byte node per source node, both
strings rebuilt through the 0x5d4a6a0 builder (referenced from open
PR #2409, modelled here as a content copy), the tag dword copied,
and each node's child subtree cloned the same way, with the new
node as the child's link argument. The source tree is never modified
and no source node is destroyed.

Node fields modelled: tag dword (+0x00), link (+0x08), next (+0x10),
first child (+0x18), string A (+0x20 object), string B (+0x40
object). The qword at +0x58 is never read or written by the
routine and is not modelled.

Cycle and null guards: the binary recurses unchecked on a cyclic
child chain, loops forever on a cyclic sibling chain, and
dereferences a null source pointer unchecked. The model raises
ValueError in those cases instead; this is a stated guard, not a
claim about the binary's behaviour there.
"""

__all__ = ["TreeNode", "clone_tree", "node_count", "preorder_tags"]

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _null_to_none(value):
    """Treat a zero 64-bit pointer qword (exact int, bool refused) as null.
    0x5d4d050 tests child (+0x18) at 0x5d4d0cb/0x5d4d159 and next (+0x10)
    at 0x5d4d0e1/0x5d4d16e with 64-bit test instructions."""
    if value is None or (type(value) is int and (value & MASK64) == 0):
        return None
    return value


def _dword(name, value):
    """Read a field at native dword width (exact integers only)."""
    # Exact int only: an int subclass masks through its own
    # __and__, so its face value is not the tag dword.
    if type(value) is not int:
        raise ValueError("%s is not a dword: %r" % (name, value))
    return value & MASK32


def _field(node, name):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # ``node.__dict__[name]``, so the clone read a key that is
    # not the documented field. The source link is never read
    # here, and unrelated extra keys stay unread.
    state = node.__dict__
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("node is missing field %r" % name)
    return state[name]


class TreeNode:
    """One 0x60-byte two-string tree node."""

    def __init__(self, tag, link=None, string_a="", string_b=""):
        self.tag = tag
        self.link = link
        self.next = None
        self.child = None
        self.string_a = string_a
        self.string_b = string_b

    def __repr__(self):
        return "TreeNode(tag=%r, a=%r, b=%r)" % (
            self.tag, self.string_a, self.string_b)


def _clone_chain(first_src, first_link, ancestors):
    """Clone first_src and its whole +0x10 sibling chain.

    The first new node's link is first_link; each later sibling's
    link is the previous new sibling, and the previous new
    sibling's next pointer is set to it. Each node's child subtree
    is cloned the same way, with the new node as its link.
    Ancestors are the source nodes above the current chain; seeing
    one again means a cycle, which the model refuses.

    The walk is iterative, with an explicit frame stack: the
    native routine recurses per child level, but a deep child
    chain is a well-formed tree, and the recursive model died
    with RecursionError on it (a few hundred levels at the
    default limit) instead of returning the clone. Each frame is
    one sibling chain: the current source node, the previous new
    sibling, the link for the current new node, the chain head,
    the source ids already seen in this chain, the new parent
    whose child slot takes this chain's head (None at the root),
    and the source/new pair awaiting its child subtree, whose
    next link is read only after that subtree is cloned, exactly
    as the recursive walk ordered the reads.
    """
    ancestors = set(ancestors)
    result = None
    # Frame: [src, prev_new, link, head, seen, parent_new, pending]
    stack = [[first_src, None, first_link, None, set(), None, None]]
    while stack:
        frame = stack[-1]
        src, prev_new, link, head, seen, parent_new, pending = frame
        if pending is not None:
            # The child subtree is cloned; resume this chain at
            # the pending node's next sibling.
            pending_src, pending_new = pending
            frame[6] = None
            ancestors.discard(id(pending_src))
            frame[1] = pending_new
            frame[2] = pending_new
            frame[0] = _field(pending_src, "next")
            continue
        src = _null_to_none(src)
        if src is None:
            stack.pop()
            if parent_new is not None:
                parent_new.child = head
            else:
                result = head
            continue
        if id(src) in seen or id(src) in ancestors:
            raise ValueError("cyclic tree structure")
        seen.add(id(src))
        # Exact node/string shapes: a TreeNode subclass can
        # spell tag/strings/child/next through properties, and
        # a non-string field is not a rebuilt string object.
        if type(src) is not TreeNode:
            raise ValueError("source node must be an exact TreeNode")
        string_a = _field(src, "string_a")
        if type(string_a) is not str:
            raise ValueError("node strings must be exact strings")
        string_b = _field(src, "string_b")
        if type(string_b) is not str:
            raise ValueError("node strings must be exact strings")
        new = TreeNode(_dword("tag", _field(src, "tag")), link=link,
                       string_a=string_a, string_b=string_b)
        if prev_new is not None:
            prev_new.next = new
        else:
            frame[3] = new
        child = _null_to_none(_field(src, "child"))
        if child is not None:
            frame[6] = (src, new)
            ancestors.add(id(src))
            stack.append([child, None, new, None, set(), new, None])
        else:
            frame[1] = new
            frame[2] = new
            frame[0] = _field(src, "next")
    return result


def clone_tree(src, link=None):
    """Clone the tree rooted at src; link is the root's +0x08.

    The returned root heads the cloned +0x10 chain, exactly as the
    binary returns the fresh root of the cloned chain.
    """
    src = _null_to_none(src)
    if src is None:
        raise ValueError("clone called on a null source node")
    if isinstance(link, bool):
        # A bool is not a pointer spelling (the sibling
        # tree_teardown_hook model refuses it as one); it was
        # stored verbatim as the root +0x08 qword.
        raise ValueError("link must not be a bool pointer spelling")
    # link is the +0x08 qword, the same pointer class as child
    # (+0x18) and next (+0x10), which _null_to_none already
    # normalises: 0 and 1<<64 are the null pointer, yet the
    # clone kept them distinct from None.
    return _clone_chain(src, _null_to_none(link), frozenset())


def _walk(root, path):
    """Yield (node, entering) over child subtrees and sibling chains.

    Iterative enter/exit walk in the recursive walkers' order
    (node, child subtree, next siblings): a deep child or
    sibling chain is well-formed, and the recursive walkers
    died with RecursionError on it instead of counting/tagging
    it. ``path`` holds the ids on the current recursion path;
    a node re-entered while still on the path is a cycle,
    while a node reached again after leaving the path (a
    shared subtree) is walked again, as before.
    """
    path = set(path)
    stack = [(root, True)]
    while stack:
        node, entering = stack.pop()
        if not entering:
            path.discard(id(node))
            continue
        node = _null_to_none(node)
        if node is None:
            continue
        if type(node) is not TreeNode or id(node) in path:
            raise ValueError("cyclic or non-exact tree structure")
        path.add(id(node))
        yield node
        stack.append((node, False))
        nxt = _null_to_none(_field(node, "next"))
        if nxt is not None:
            stack.append((nxt, True))
        child = _null_to_none(_field(node, "child"))
        if child is not None:
            stack.append((child, True))


def node_count(root, _path=frozenset()):
    """Count nodes in a tree (child subtrees plus sibling chains)."""
    return sum(1 for _node in _walk(root, _path))


def preorder_tags(root, _path=frozenset()):
    """Tags in pre-order: node, child subtree, then next siblings."""
    return [_dword("tag", _field(node, "tag"))
            for node in _walk(root, _path)]
