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

    Explicit stack, not Python recursion: the binary recurses on
    its native stack for a deep +0x18 child chain, so such a chain
    is in-domain and must not exhaust the Python call stack (a
    3000-node child chain raised RecursionError before). Frames
    are [src, link, prev_new, head, seen, attach, ancestor_id,
    pending]: attach is the new parent awaiting this chain's head
    as its child, ancestor_id is the source id added to ancestors
    for this frame (removed when it finishes), and pending is the
    source node whose next field is read once its child chain has
    been cloned, preserving the original read order.
    """
    ancestors = set(ancestors)
    stack = [[first_src, first_link, None, None, set(), None,
              None, None]]
    result = None
    while stack:
        frame = stack[-1]
        src, link, prev_new, head, seen, attach, ancestor_id, \
            pending = frame
        if pending is not None:
            frame[7] = None
            frame[0] = _field(pending, "next")
            continue
        if src is None:
            stack.pop()
            if ancestor_id is not None:
                ancestors.discard(ancestor_id)
            if attach is not None:
                attach.child = head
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
        frame[2] = new
        frame[1] = new
        child = _field(src, "child")
        if child is not None:
            frame[7] = src
            ancestors.add(id(src))
            stack.append([child, new, None, None, set(), new,
                          id(src), None])
        else:
            frame[0] = _field(src, "next")
    return result


def clone_tree(src, link=None):
    """Clone the tree rooted at src; link is the root's +0x08.

    The returned root heads the cloned +0x10 chain, exactly as the
    binary returns the fresh root of the cloned chain.
    """
    if src is None:
        raise ValueError("clone called on a null source node")
    return _clone_chain(src, link, frozenset())


def _walk(root, _path, read_tag):
    """Iterative node_count/preorder_tags walk.

    Returns (count, tags). Explicit stack, not Python recursion:
    a deep child chain or a long sibling chain is in-domain (the
    binary walks both on its native stack / in a loop), so neither
    may exhaust the Python call stack. The path set holds every
    node on the current child/next descent exactly as the
    recursive _path argument did -- a node stays on the path for
    its child subtree and its next chain, and leaves afterwards,
    so shared subtrees off the path are still walked again while
    cycles are refused. Field read order is preserved: tag (when
    read), then child, then next after the child subtree.
    """
    if root is None:
        return 0, []
    path = set(_path)
    count = 0
    tags = []
    # Frames are (node, stage): 0 enter, 1 child done (read next),
    # 2 leave (drop from path).
    stack = [(root, 0)]
    while stack:
        node, stage = stack.pop()
        if stage == 2:
            path.discard(id(node))
            continue
        if stage == 1:
            stack.append((node, 2))
            nxt = _field(node, "next")
            if nxt is not None:
                stack.append((nxt, 0))
            continue
        if type(node) is not TreeNode or id(node) in path:
            raise ValueError("cyclic or non-exact tree structure")
        path.add(id(node))
        count += 1
        if read_tag:
            tags.append(_dword("tag", _field(node, "tag")))
        stack.append((node, 1))
        child = _field(node, "child")
        if child is not None:
            stack.append((child, 0))
    return count, tags


def node_count(root, _path=frozenset()):
    """Count nodes in a tree (child subtrees plus sibling chains)."""
    return _walk(root, _path, read_tag=False)[0]


def preorder_tags(root, _path=frozenset()):
    """Tags in pre-order: node, child subtree, then next siblings."""
    return _walk(root, _path, read_tag=True)[1]
