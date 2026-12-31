"""Python model of the node #115 0x60-byte tree family.

Routines (node #115 work binary, digest
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  * string construct 0x5d4a6a0: build a string at dst from [begin, end).
  * tree teardown 0x5d4cfd0: free a tree of 0x60-byte nodes.
  * tree copy 0x5d4d050: deep-copy such a tree.

Node layout (0x60 bytes):
  +0x00 dword tag (copied verbatim by copy, never read by teardown)
  +0x04..+0x07 untouched by both routines
  +0x08 link value (copy stores the incoming link / previous copy)
  +0x0c..+0x0f untouched by both routines
  +0x10 next sibling (teardown walks it, copy chains through it)
  +0x18 child-list head (teardown recurses into it, copy recurses)
  +0x20 string A: ptr +0x20, size +0x28, capacity-or-inline +0x30
  +0x40 string B: ptr +0x40, size +0x48, capacity-or-inline +0x50

A string is inline when its stored pointer equals the address of
its own capacity/inline slot (+0x30 for A, +0x50 for B); the
binary compares exactly that. A heap string is freed with
operator delete(ptr, capacity + 1).

Model guards (not binary behaviour): the binary dereferences a
null copy source and recurses forever on a cyclic tree; the
model raises ValueError for a null source, a missing field, an
inverted string range, or a revisited node, so tests stay finite.
"""


def _getattr_strict(value, name, *args):
    """getattr(value, name[, default]) refusing an empty computed name.

    A computed attribute name that silently collapsed to "" never
    identifies a real attribute: getattr(obj, "", default) returns
    the default, indistinguishable from a legitimately missing
    attribute, so a stripped field name or empty marker is masked
    as "absent" and surfaces far downstream. Reject an empty str
    name; every other call delegates unchanged, including the
    optional default.
    """
    if isinstance(name, str) and not name:
        raise ValueError("getattr name is empty; refusing silent default on %r" % (value,))
    return getattr(value, name, *args)


SSO_LIMIT = 15
NODE_SIZE = 0x60
MASK64 = (1 << 64) - 1


def _null_to_none(value):
    """Treat a zero 64-bit pointer qword (exact int, bool refused) as null.
    0x5d4cfd0 and 0x5d4d050 test node/child/next pointers with 64-bit test."""
    if value is None or (type(value) is int and (value & MASK64) == 0):
        return None
    return value


def _exact_dword(value, name):
    # The +0x00 tag is a dword: bool/float spellings never alias.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFFFFFFFF


def _bytes_like(value, name):
    # A raw byte string: list spellings refuse, multi-byte-format
    # memoryviews are measured in underlying bytes, not elements.
    # Exact byte buffers only: a bytes/bytearray subclass can lie
    # about the string it spells; a multi-byte-format memoryview
    # still measures in underlying bytes, as pinned.
    if type(value) not in (bytes, bytearray, memoryview) or (
            type(value) is memoryview and (value.ndim != 1
                                           or not value.c_contiguous)):
        # bytes() compacts a strided view into a string that
        # exists nowhere contiguously in the caller's buffer; a
        # multi-dimensional (or 0-d) view is C-contiguous yet
        # flattens through bytes() the same way.
        raise ValueError("%s must be a byte buffer" % name)
    return bytes(value)


class Node:
    """One 0x60-byte tree node: tag, link, next, child, strings."""

    def __init__(self, name, tag=0, link=None, next_node=None,
                 child=None, s20=b"", s40=b""):
        if type(name) is not str:
            raise ValueError("node name must be an exact string")
        self.name = name
        self.tag = _exact_dword(tag, "tag")
        self.link = link
        self.next = next_node
        self.child = child
        self.s20 = _bytes_like(s20, "string A")
        self.s40 = _bytes_like(s40, "string B")

    def __repr__(self):
        return "Node(%r)" % self.name


def construct_string(data):
    """Model of 0x5d4a6a0 for a byte string given as bytes.

    Returns (buffer, size, inline, capacity): buffer is the byte
    content plus the binary's trailing NUL is NOT part of the
    returned content; size is the length; inline is True when
    length <= 15 (the binary's short path, writing into the
    caller's preset inline buffer); capacity is None for inline
    strings and the requested length for heap strings. The
    binary's _M_create may reserve more than the requested
    length; the model normalizes heap capacity to the requested
    length, which does not change any observable byte, size, or
    NUL-terminator behaviour.
    """
    data = _bytes_like(data, "string input")
    size = len(data)
    if size <= SSO_LIMIT:
        return (data, size, True, None)
    return (data, size, False, size)


def _require(node, field):
    value = _getattr_strict(node, field, None)
    if node is None:
        raise ValueError("null node")
    return value


def _exact_node(node, fields=("name", "child", "next", "s20", "s40")):
    # Nodes are exact Node records: a subclass or duck object
    # spells name/tag/child/next/strings through properties the
    # walk would free or copy as if they were the node's fields,
    # and a mutated non-string name crashes raw on the copy.
    if type(node) is not Node:
        raise ValueError("node must be an exact Node")
    # A field deleted after construction crashed the walk/copy
    # with a raw AttributeError instead of the ValueError every
    # other malformed spelling gets. Only the fields the calling
    # path actually reads are checked, so an unread deleted slot
    # (e.g. tag on the teardown path) stays unread.
    for field in fields:
        try:
            object.__getattribute__(node, field)
        except AttributeError:
            raise ValueError(
                "node is missing field %r" % field) from None
    if type(node.name) is not str:
        raise ValueError("node name must be an exact string")
    return node


def teardown(head):
    """Model of 0x5d4cfd0. Returns the ordered freed-block list.

    Each entry is ("node", name, 0x60) or ("string", owner, which,
    capacity + 1) for a heap string. A null head frees nothing.
    Order per node: the whole child subtree first (child head's
    own chain in order), then string B, then string A, then the
    node itself, then the next sibling. Note the binary disposes
    string B (+0x40) before string A (+0x20) inside one node.
    Inline strings (length <= 15 in the model, matching the
    binary's pointer-equality rule) free nothing.
    """
    freed = []
    seen = set()
    # Explicit stack, not recursion on child/next: a child or
    # sibling chain a few hundred deep used to raise
    # RecursionError before the walk finished. Frames are
    # ("walk", node) to enter a node and ("emit", node) for its
    # string/node events after its child subtree; the next
    # sibling is entered only after the emit frame.
    stack = [("walk", head)]
    while stack:
        kind, node = stack.pop()
        if kind == "emit":
            for which, data in (("B", node.s40), ("A", node.s20)):
                _buffer, _size, inline, capacity = construct_string(data)
                if not inline:
                    freed.append(("string", node.name, which, capacity + 1))
            freed.append(("node", node.name, NODE_SIZE))
            continue
        node = _null_to_none(node)
        if node is None:
            continue
        _exact_node(node)
        if id(node) in seen:
            raise ValueError("cycle in tree: %r revisited" % node.name)
        seen.add(id(node))
        stack.append(("walk", node.next))
        stack.append(("emit", node))
        stack.append(("walk", node.child))
    return freed


def copy_tree(head, link):
    """Model of 0x5d4d050. Returns (head copy, allocation order).

    The head copy's link is the incoming link value; every
    sibling copy's link is the previous copy. Strings are
    rebuilt by construct_string, so a copy's string is inline
    exactly when its length is <= 15, whatever the source form
    was. Allocation order: head, then the head's child subtree
    (depth-first, siblings in order), then each sibling in
    order, each with its own child subtree. Fresh copies leave
    +0x10/+0x18 zeroed until the loop links them, matching the
    binary's explicit zero stores.
    """
    head = _null_to_none(head)
    if head is None:
        raise ValueError("null copy source")
    order = []
    seen = set()
    # Explicit stack, not recursion on the child link: copying a
    # child chain a few hundred deep used to raise RecursionError
    # partway, after allocating the copies above it. Each task is
    # (source, link, parent_copy, previous_copy): a child head
    # links from its parent copy, a sibling from the previous
    # copy. Pushing the sibling task before the child task keeps
    # the allocation order head, child subtree, then siblings.
    head_copy = None
    stack = [(head, link, None, None)]
    while stack:
        source, link_value, parent, previous = stack.pop()
        _exact_node(source, ("name", "tag", "child", "next", "s20", "s40"))
        if id(source) in seen:
            raise ValueError("cycle in tree: %r revisited" % source.name)
        seen.add(id(source))
        made = Node(source.name + "'", tag=source.tag, link=link_value)
        order.append(made.name)
        made.s20 = construct_string(source.s20)[0]
        made.s40 = construct_string(source.s40)[0]
        if parent is not None:
            parent.child = made
        if previous is not None:
            previous.next = made
        if head_copy is None:
            head_copy = made
        nxt = _null_to_none(source.next)
        if nxt is not None:
            stack.append((nxt, made, None, made))
        child = _null_to_none(source.child)
        if child is not None:
            stack.append((child, made, made, None))
    return head_copy, order
