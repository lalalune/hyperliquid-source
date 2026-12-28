"""Model of node #115 RB-tree unique-insert position search,
0x5d4e260 (hinted) with its unhinted fallback 0x5d49910 (RE-001).

The routines operate on a libstdc++-layout red-black tree whose key
is a single byte stored at node offset +0x20 (the first payload
byte after the 32-byte node base: color +0x00, parent +0x08, left
+0x10, right +0x18). The tree object holds its header node at
+0x08, so the header's parent slot (tree +0x10) is the root, its
left slot (tree +0x18) is the leftmost node, its right slot
(tree +0x20) is the rightmost node, and the node count lives at
tree +0x28. The header node itself stands in for the end iterator.

Pinned return convention (see
research/work-items/RE-001-rb-insert-hint-4e260-115/):

- (node, None): the key is already present; node is the existing
  node. The binary's only observed consumer tests the second slot
  for null and takes its duplicate path in exactly this case.
- (None, parent): the key is absent; insert it as a child of
  parent (left child when the key is below parent, right child
  when above -- the descent that produced the parent decides).
- (node, node): returned only by the hinted routine when the hint
  already brackets the key tightly (hint == leftmost with a smaller
  key, or the predecessor/successor sits in the hint's own child
  slot). The pair is reproduced exactly; how a caller consumes a
  doubled pair is not pinned by this packet, and the model does
  not guess at it.

The increment/decrement steps are the libstdc++ in-order
successor/predecessor walks the binary calls through the PLT
(_ZSt18_Rb_tree_increment / _ZSt18_Rb_tree_decrement); their
bodies are not in these excerpts, only their call sites and the
branch outcomes that depend on them. The model implements the
standard walks and never calls them on the header sentinel, just
as the binary never does on the paths that reach them.
"""

HEADER = "header"
_MISSING = object()

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value



class Node:
    """One tree node: a u8 key plus BST links."""

    def __init__(self, key):
        if not 0 <= _exact(key, "key") <= 0xFF:
            raise ValueError("key must be a single byte")
        self.key = key
        self.parent = None
        self.left = None
        self.right = None

    def __repr__(self):
        return f"Node({self.key})"


class Tree:
    """A tree object with a header sentinel standing in for end."""

    def __init__(self):
        # The header is a distinct object, never a real node.
        self.header = Node(0)
        self.header.is_header = True
        self.root = None
        self.count = 0

    @property
    def leftmost(self):
        node = _exact_node(self.root, "root", allow_none=True)
        if node is None:
            return self.header
        seen = set()
        while not _is_null_qword(node.left):
            if id(node) in seen:
                raise ValueError("left links cycle")
            seen.add(id(node))
            node = _exact_node(node.left, "left link")
        return node

    @property
    def rightmost(self):
        node = _exact_node(self.root, "root", allow_none=True)
        if node is None:
            return self.header
        seen = set()
        while not _is_null_qword(node.right):
            if id(node) in seen:
                raise ValueError("right links cycle")
            seen.add(id(node))
            node = _exact_node(node.right, "right link")
        return node


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # 0x5d4991c / 0x5d4993e / 0x5d4e31b / 0x5d4e33e: test %reg,%reg; jne.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact_node(node, name, allow_none=False, allow_header=False):
    # Tree links hold exact Node objects (or None / 64-bit zero qword for a null
    # link): a namespace/dict spelling with key/left/right
    # attributes is not a node in this tree. The header sentinel
    # (marked is_header exactly True) is likewise not a real
    # node: it must never appear as root or in a tree link, and
    # a lying marker spelling (1, "yes", ...) is not a node
    # either.
    if _is_null_qword(node) and allow_none:
        return None
    if type(node) is not Node:
        raise ValueError("%s must be an exact Node" % name)
    marker = getattr(node, "is_header", False)
    if allow_header:
        if marker is not True:
            raise ValueError("header must be the marked sentinel")
    elif marker is not False:
        raise ValueError("%s must not be the header sentinel" % name)
    return node


def _exact_tree(tree):
    if type(tree) is not Tree:
        raise ValueError("tree must be an exact Tree")
    _exact_node(getattr(tree, "header", None), "header",
                allow_header=True)
    if not hasattr(tree, "root"):
        raise ValueError("root must be present")
    _exact_node(tree.root, "root", allow_none=True)
    # Validate the whole shape up front: the header never sits
    # in the tree, and every parent link points back at the
    # node that links to it, so the successor/predecessor
    # walks cannot escape into a detached foreign node and
    # return it as an insert parent.
    _tree_nodes(tree)
    # The insert searches assume BST ordering: a left subtree
    # holding a greater key (or a repeated key) makes the descent
    # walk past an existing key and report it insertable into a
    # unique tree. Refuse a tree whose in-order keys are not
    # strictly increasing.
    keys = []
    stack = []
    node = tree.root if not _is_null_qword(tree.root) else None
    while stack or node is not None:
        while node is not None:
            stack.append(node)
            node = node.left if not _is_null_qword(node.left) else None
        node = stack.pop()
        keys.append(_node_key(node))
        node = node.right if not _is_null_qword(node.right) else None
    if any(keys[i] >= keys[i + 1] for i in range(len(keys) - 1)):
        raise ValueError("tree keys are not in BST order")
    return tree


def _tree_nodes(tree):
    # Every node reachable from the root, refusing foreign
    # links, the header sentinel in a link, parent links that
    # do not point back at the linking node (the root's parent
    # is None in this model), and cycles instead of looping
    # on them forever.
    nodes = []
    seen = set()
    stack = [(tree.root, None)] if not _is_null_qword(tree.root) else []
    while stack:
        node, parent = stack.pop()
        _exact_node(node, "tree link")
        if node is tree.header:
            raise ValueError("header must not sit in the tree")
        actual_parent = getattr(node, "parent", _MISSING)
        if parent is None:
            if not _is_null_qword(actual_parent):
                raise ValueError("parent link does not match tree")
        elif actual_parent is not parent:
            raise ValueError("parent link does not match tree")
        if id(node) in seen:
            raise ValueError("tree links cycle")
        seen.add(id(node))
        nodes.append(node)
        for link in (getattr(node, "left", _MISSING),
                     getattr(node, "right", _MISSING)):
            if not _is_null_qword(link):
                stack.append((link, node))
    return nodes


def increment(node):
    """In-order successor of a real node (never the header here)."""
    _exact_node(node, "node")
    if not _is_null_qword(node.right):
        node = _exact_node(node.right, "right link")
        seen = set()
        while not _is_null_qword(node.left):
            if id(node) in seen:
                raise ValueError("left links cycle")
            seen.add(id(node))
            node = _exact_node(node.left, "left link")
        return node
    parent = _exact_node(node.parent, "parent link", allow_none=True)
    seen = set()
    while not _is_null_qword(parent) and node is parent.right:
        if id(parent) in seen:
            raise ValueError("parent links cycle")
        seen.add(id(parent))
        node = parent
        parent = _exact_node(parent.parent, "parent link",
                             allow_none=True)
    if _is_null_qword(parent):
        raise ValueError("successor of the rightmost node is end")
    return parent


def decrement(node):
    """In-order predecessor of a real node (never the header here)."""
    _exact_node(node, "node")
    if not _is_null_qword(node.left):
        node = _exact_node(node.left, "left link")
        seen = set()
        while not _is_null_qword(node.right):
            if id(node) in seen:
                raise ValueError("right links cycle")
            seen.add(id(node))
            node = _exact_node(node.right, "right link")
        return node
    parent = _exact_node(node.parent, "parent link", allow_none=True)
    seen = set()
    while not _is_null_qword(parent) and node is parent.left:
        if id(parent) in seen:
            raise ValueError("parent links cycle")
        seen.add(id(parent))
        node = parent
        parent = _exact_node(parent.parent, "parent link",
                             allow_none=True)
    if _is_null_qword(parent):
        raise ValueError("predecessor of the leftmost node is end")
    return parent


def _key_byte(key):
    # The search key is the single payload byte at node +0x20.
    return _exact(key, "key") & 0xFF


def _node_key(node):
    # Re-read a stored node key at byte width (it may have been
    # mutated past the constructor).
    return _exact(getattr(node, "key", None), "node key") & 0xFF


def get_insert_unique_pos(tree, key):
    """Unhinted search 0x5d49910: the plain tree descent."""
    _exact_tree(tree)
    key = _key_byte(key)
    x = tree.root
    y = tree.header
    comp = True  # went-left on the last step; True before any step
    seen = set()
    while not _is_null_qword(x):
        _exact_node(x, "tree link")
        if id(x) in seen:
            raise ValueError("tree links cycle")
        seen.add(id(x))
        y = x
        comp = key < _node_key(x)
        x = x.left if comp else x.right
    if comp:
        if y is tree.leftmost:
            return (None, y)
        j = decrement(y)
    else:
        j = y
    if _node_key(j) < key:
        return (None, y)
    return (j, None)


def get_insert_hint_unique_pos(tree, hint, key):
    """Hinted search 0x5d4e260; hint is a node or tree.header (end)."""
    _exact_tree(tree)
    key = _key_byte(key)
    if hint is not tree.header:
        # The hint is an iterator into this tree: a detached or
        # foreign node with an equal key is not the duplicate
        # the (node, None) return would claim it to be.
        _exact_node(hint, "hint")
        if all(hint is not node for node in _tree_nodes(tree)):
            raise ValueError("hint is not a node of this tree")
    if hint is tree.header:
        # Node count is the qword at tree +0x28.
        count = _exact(getattr(tree, "count", None),
                       "node count") & ((1 << 64) - 1)
        if count > 0 and _node_key(tree.rightmost) < key:
            return (None, tree.rightmost)
        # The hinted routine inlines this same descent here; the
        # model delegates to the unhinted routine, which the binary
        # also reaches by tail jump on the other fallback paths.
        return get_insert_unique_pos(tree, key)
    if key < _node_key(hint):
        if hint is tree.leftmost:
            return (hint, hint)
        before = decrement(hint)
        if _node_key(before) < key:
            if _is_null_qword(before.right):
                return (None, before)
            return (hint, hint)
        return get_insert_unique_pos(tree, key)
    if _node_key(hint) < key:
        if hint is tree.rightmost:
            return (None, tree.rightmost)
        after = increment(hint)
        if key < _node_key(after):
            if _is_null_qword(hint.right):
                return (None, hint)
            return (after, after)
        return get_insert_unique_pos(tree, key)
    return (hint, None)
