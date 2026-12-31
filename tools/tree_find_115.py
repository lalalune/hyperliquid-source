"""Python model of the node #115 tree find at 0x5d4ec40.

The routine takes a tree header pointer (as an integer id in this
model), a key pointer and a key length, and returns the address of
the node whose key string equals the search key, or the header
sentinel (header + 0x08) when no such node exists.

Node layout, as read by the routine (other fields are never read):
  +0x10  left child (node id; None or a zero qword is null)
  +0x18  right child (node id; None or a zero qword is null)
  +0x20  key string pointer (modelled as the key bytes)
  +0x28  key string length

Header layout, as read by the routine:
  +0x08  sentinel value returned when nothing is found
  +0x10  root node id (None or a zero qword is null)

The walk is a lower_bound walk with an equality recheck, transcribed
literally from the disassembly (see the work-item README for the
site-by-site trace):

  * Compare the current node key against the search key as strings:
    memcmp over the shorter length, then compare the wrapped
    qword difference as signed (a difference at or
    above 2**31 counts as positive; at or below -2**31 - 1 counts
    as negative).
  * Node key < search key: step to the right child (+0x18).
  * Node key >= search key: record the node as the candidate, then
    step to the left child (+0x10).
  * At a null child, recheck the candidate: return it only when
    comparing the search key against the candidate key gives a
    result >= 0 (same saturated string comparison, opposite
    orientation); otherwise return the sentinel. Combined with
    the walk invariant that every recorded candidate satisfies
    node key >= search key, the net result is exact equality:
    the returned node is returned only when its key equals the
    search key.

The model raises on a null child that is not a recorded link, on a
missing node id, and on a cyclic walk (bounded by the node count),
because the binary dereferences unchecked there and no live tree
goes there.
"""


def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



INT32_MAX = 0x7FFFFFFF
INT32_MIN = -0x80000000

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _link(value, name):
    # A root/child link is a qword and null when it is zero:
    # test %r14,%r14 at 0x5d4ec5b, 0x5d4ec7c and 0x5d4ecc8.
    if value is None:
        return None
    return (_exact(value, name) & ((1 << 64) - 1)) or None


def _bytes_like(value, name):
    # Exact buffer types only: a subclass can override __bytes__
    # and substitute a different key than the one it was built with.
    if type(value) not in (bytes, bytearray, memoryview) or (
            type(value) is memoryview and value.itemsize != 1):
        raise ValueError("%s must be an exact bytes-like buffer" % name)
    # A strided view is not the contiguous key string: bytes()
    # would compact every other byte, spelling a key the tree
    # never held and fabricating an exact hit. A
    # multi-dimensional (or 0-d) view is C-contiguous yet
    # flattens through bytes() the same way, so it spells a
    # key nobody stored flat.
    if type(value) is memoryview and (value.ndim != 1
                                      or not value.c_contiguous):
        raise ValueError("%s must be a contiguous buffer" % name)
    return bytes(value)



def string_compare(left, left_len, right, right_len):
    """Saturated string comparison, as the routine computes it.

    Compare the first min(left_len, right_len) bytes. On a tie,
    interpret the low qword of the length difference as signed.
    Keep an int32 result when representable and return its sign
    otherwise. The length arguments are stored qwords. Raise ValueError
    for a negative stored length, or when the supplied bytes tie
    but the comparison would need bytes past a supplied buffer.
    """
    left = _bytes_like(left, "left key")
    right = _bytes_like(right, "right key")
    left_len = _exact(left_len, "left length")
    right_len = _exact(right_len, "right length")
    if left_len < 0 or right_len < 0:
        raise ValueError("negative stored length")
    # Stored lengths are qwords at +0x28 / in the key record.
    left_len &= (1 << 64) - 1
    right_len &= (1 << 64) - 1
    n = min(left_len, right_len)
    head = left[:n]
    other = right[:n]
    # The stored lengths may exceed the supplied buffers (the
    # saturation cases pin that), but only while the outcome is
    # already decided: a difference inside the supplied overlap,
    # or a min length the buffers cover. When the supplied bytes
    # tie and the memcmp would read past a buffer, the deciding
    # byte was not supplied; refuse instead of letting Python's
    # slice truncation invent it as a shorter string.
    overlap = min(len(head), len(other))
    if head[:overlap] != other[:overlap]:
        return -1 if head[:overlap] < other[:overlap] else 1
    if len(head) < n or len(other) < n:
        raise ValueError(
            "comparison needs bytes beyond the supplied buffer")
    # Both subtractions (0x5d4eca4 and 0x5d4ecfa) feed fresh
    # signed comparisons of the wrapped register value.
    diff = (left_len - right_len) & ((1 << 64) - 1)
    if diff >= 1 << 63:
        diff -= 1 << 64
    if diff >= 0x80000000:
        return 1
    if diff <= -0x80000001:
        return -1
    return diff


class Node:
    """One tree node: key bytes plus left/right child ids."""

    def __init__(self, key, left=None, right=None):
        self.key = _bytes_like(key, "node key")
        self.left = left
        self.right = right


class Tree:
    """Header plus nodes, addressed by integer ids.

    The sentinel is header + 0x08; node ids are the model
    addresses. The header itself is never a node.
    """

    def __init__(self, header, root=None):
        # Header/node ids are qword addresses; the sentinel is
        # header + 0x08 with wrapping addition.
        self.header = _exact(header, "header") & ((1 << 64) - 1)
        self.sentinel = (self.header + 0x08) & ((1 << 64) - 1)
        self.root = _link(root, "root")
        if self.root == self.sentinel:
            raise ValueError("root must not be the header sentinel")
        # The header itself is never a node: a root at the header
        # address would let the walk return the header struct's
        # own address as a found node.
        if self.root == self.header:
            raise ValueError("root must not be the header itself")
        self.nodes = {}

    def add(self, node_id, node):
        node_id = _exact(node_id, "node id") & ((1 << 64) - 1)
        # The sentinel is the header's own embedded node: a real
        # node registered there is indistinguishable from a miss,
        # because the walk records candidates by id and compares
        # against the sentinel to decide nothing was found.
        if node_id == self.sentinel:
            raise ValueError("node id must not be the header sentinel")
        if node_id == self.header:
            raise ValueError("node id must not be the header itself")
        if type(node) is not Node:
            raise ValueError("node must be an exact Node")
        self.nodes[node_id] = node


def tree_find(tree, key):
    """Return the node id whose key equals key, else the sentinel."""
    key = _bytes_like(key, "search key")
    # The walk reads the header and every reached node through
    # their attributes: a foreign tree/node spelling, a Node
    # subclass carrying a substituted key, or
    # a mutated sentinel/root/header spelling would fabricate
    # a hit or a miss the registered tree never had. Require
    # the exact Tree with the exact qword header, sentinel and
    # root its constructor derived, and exact Nodes below.
    if type(tree) is not Tree:
        raise ValueError("tree must be an exact Tree")
    if type(tree.header) is not int \
            or not 0 <= tree.header <= (1 << 64) - 1 \
            or type(tree.sentinel) is not int \
            or tree.sentinel != (tree.header + 0x08) & ((1 << 64) - 1):
        raise ValueError("tree header/sentinel must be exact qwords")
    if tree.root is not None and (type(tree.root) is not int
                                  or not 0 <= tree.root
                                  <= (1 << 64) - 1):
        raise ValueError("tree root must be an exact qword")
    if type(tree.nodes) is not dict:
        raise ValueError("tree nodes must be an exact dict")
    sentinel = tree.sentinel
    candidate = sentinel
    node_id = _link(tree.root, "root")
    if node_id is None:
        return sentinel
    seen = set()
    while True:
        if node_id == sentinel:
            raise ValueError("walk reached the header sentinel as a node")
        # A mutated root/child link (or a directly forged nodes
        # entry) can still spell the header address after
        # construction; the header is never a node, so the walk
        # must not resolve it as one.
        if node_id == tree.header:
            raise ValueError("walk reached the header itself as a node")
        if node_id in seen:
            raise ValueError("cyclic walk at %#x" % node_id)
        seen.add(node_id)
        node = _get_strict(tree.nodes, node_id)
        if node is None:
            raise ValueError("dangling node %#x" % node_id)
        if type(node) is not Node:
            raise ValueError("node must be an exact Node")
        cmp = string_compare(node.key, len(node.key), key, len(key))
        if cmp < 0:
            node_id = _link(node.right, "node id")
            if node_id is None:
                break
        else:
            candidate = node_id
            node_id = _link(node.left, "node id")
            if node_id is None:
                break
    if candidate == sentinel:
        return sentinel
    cand = tree.nodes[candidate]
    check = string_compare(key, len(key), cand.key, len(cand.key))
    if check < 0:
        return sentinel
    return candidate
