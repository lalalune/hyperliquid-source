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
    """
    head = None
    prev_new = None
    link = first_link
    src = first_src
    seen = set()
    while src is not None:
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
            head = new
        child = _field(src, "child")
        if child is not None:
            new.child = _clone_chain(child, first_link=new,
                                     ancestors=ancestors | {id(src)})
        prev_new = new
        link = new
        src = _field(src, "next")
    return head


def clone_tree(src, link=None):
    """Clone the tree rooted at src; link is the root's +0x08.

    The returned root heads the cloned +0x10 chain, exactly as the
    binary returns the fresh root of the cloned chain.
    """
    if src is None:
        raise ValueError("clone called on a null source node")
    return _clone_chain(src, link, frozenset())


def node_count(root, _path=frozenset()):
    """Count nodes in a tree (child subtrees plus sibling chains)."""
    if root is None:
        return 0
    if type(root) is not TreeNode or id(root) in _path:
        raise ValueError("cyclic or non-exact tree structure")
    _path = _path | {id(root)}
    total = 1
    child = _field(root, "child")
    if child is not None:
        total += node_count(child, _path)
    nxt = _field(root, "next")
    if nxt is not None:
        total += node_count(nxt, _path)
    return total


def preorder_tags(root, _path=frozenset()):
    """Tags in pre-order: node, child subtree, then next siblings."""
    if root is None:
        return []
    if type(root) is not TreeNode or id(root) in _path:
        raise ValueError("cyclic or non-exact tree structure")
    _path = _path | {id(root)}
    tags = [_dword("tag", _field(root, "tag"))]
    child = _field(root, "child")
    if child is not None:
        tags.extend(preorder_tags(child, _path))
    nxt = _field(root, "next")
    if nxt is not None:
        tags.extend(preorder_tags(nxt, _path))
    return tags
