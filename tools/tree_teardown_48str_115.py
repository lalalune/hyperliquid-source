"""Model of node #115 routine 0x5d4d890: teardown of a sibling chain
of 0x48-byte tree nodes, each carrying one string field.

Node layout (offsets the routine actually reads; everything else is
recorded as never read, not modelled):
  +0x10  next sibling (or 0)
  +0x18  first child (or 0)
  +0x28  string pointer
  +0x38  string capacity-or-inline slot: the string is inline exactly
         when its pointer equals the address of its own +0x38 slot;
         a heap string is freed as delete(pointer, capacity + 1).
The routine never reads +0x00, +0x08, +0x20 or the string size slot
(+0x30); the model therefore does not use them either.

Net behaviour (the binary unrolls several child-chain levels
inline and recurses for deeper levels; the observable order is
identical either way): a null head destroys nothing. Otherwise, for
each node in the +0x10 chain in order: destroy that node's whole
+0x18 child chain first, then dispose the node's string, then delete
the node with size 0x48, and advance to the +0x10 successor that was
loaded before the deletes. Net order is post-order: children before
their parent, siblings in chain order, each node exactly once on a
well-formed tree.

The model raises on a cyclic structure, where the binary would loop
forever; that guard is a model safety property, not a binary claim.
"""

_DELETED_SIZE = 0x48
MASK64 = (1 << 64) - 1


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted slot.

    Construction validated the field once, but deleting it after
    construction used to crash the teardown with AttributeError
    instead of the ValueError every other malformed shape gets.
    Only fields on the arm actually read go through here, so a
    deleted unread slot (capacity on the inline arm) stays unread.
    """
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        raise ValueError("%s is missing field %r" % (label, name))
    if type(state) is not dict or name not in state:
        raise ValueError("%s is missing field %r" % (label, name))
    return state[name]


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


class StringField:
    """One string triple as the routine sees it.

    ``data`` is the string bytes. ``inline`` selects the inline case
    (pointer equals the node's own +0x38 slot address). ``capacity``
    is meaningful only for heap strings and is the value the binary
    reads from +0x38 when freeing.
    """

    def __init__(self, data=b"", inline=True, capacity=None):
        # The data is the string's bytes: bytes() alone spells
        # an int as that many zero bytes and a list as its byte
        # values, neither of which is the modelled string.
        if type(data) not in (bytes, bytearray, memoryview):
            raise ValueError("data must be exact bytes-like")
        # A strided memoryview compacts under bytes() (every
        # other byte) and a multi-dimensional one flattens, so
        # the string would hold bytes at offsets the binary
        # never reads as the string; only a contiguous 1-D
        # view spells the string's bytes.
        if type(data) is memoryview and (data.ndim != 1
                                         or not data.c_contiguous):
            raise ValueError("data must be exact bytes-like")
        self.data = bytes(data)
        # Inline is the pointer-equals-slot fact, a boolean:
        # "false"/1 must not select the inline arm (and skip
        # the capacity read) by truthiness.
        if type(inline) is not bool:
            raise ValueError("inline must be an exact bool")
        if inline:
            self.inline = True
            self.capacity = None
        else:
            if capacity is None or _qword("capacity", capacity) < len(self.data):
                raise ValueError("heap string needs capacity >= length")
            self.inline = False
            self.capacity = capacity

    def dispose_size(self):
        """Delete size for the heap case, or None for inline."""
        # Re-read the arm exactly: an inline replaced after
        # construction must not select the inline arm (and
        # leave capacity unread) by truthiness.
        inline = _field(self, "inline", "string field")
        if type(inline) is not bool:
            raise ValueError("inline must be an exact bool")
        if inline:
            return None
        capacity = _qword("capacity",
                          _field(self, "capacity", "string field"))
        # Construction pinned capacity >= len(data), but the
        # slots are plain attributes: data replaced by a
        # longer string (or capacity shrunk) after
        # construction freed the heap buffer at capacity+1,
        # undersized for the string it supposedly holds.
        # Re-read the invariant on the heap arm; the inline
        # arm above still leaves data/capacity unread.
        data = _field(self, "data", "string field")
        if type(data) is not bytes or capacity < len(data):
            raise ValueError(
                "heap string needs capacity >= length")
        return (capacity + 1) & MASK64


class Node:
    """One 0x48-byte tree node. ``name`` is a test label only."""

    def __init__(self, name, string=None, child=None, next_=None):
        self.name = name
        self.string = string if string is not None else StringField()
        self.child = child
        self.next = next_


def _is_null_qword(value):
    # 0x5d4d8a3 / 0x5d4d8ba / 0x5d4d8cc..0x5d4d8f3: test %reg,%reg treats 64-bit zero pointers as null.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def destroy_chain(head):
    """Destroy the sibling chain starting at ``head``.

    Returns a list of events in destruction order:
    ("string", node name, delete size or None) for each disposed
    string, followed by ("node", node name, 0x48) for the node
    delete itself -- the string event always precedes its node event,
    matching the binary's per-node sequence.
    """
    events = []
    seen = set()
    # Avoid Python's recursion limit while preserving the order of
    # child release, successor read, string disposal and node delete.
    stack = [("chain", head)]
    while stack:
        kind, node = stack.pop()
        if kind == "emit":
            # 0x5d4d934 calls the child, then 0x5d4d93d loads +0x10
            # before either delete. The root reads +0x10 at 0x5d4dbb7.
            stack.append(("chain", _field(node, "next", "node")))
            name = _field(node, "name", "node")
            events.append(("string", name,
                           _field(node, "string",
                                  "node").dispose_size()))
            events.append(("node", name, _DELETED_SIZE))
            continue
        if _is_null_qword(node):
            continue
        # The chain holds modelled nodes: a fake object
        # spelling name/string/child/next walked the teardown
        # as a node, and a fake string spelled its delete size
        # through dispose_size. A StringField subclass stays
        # readable, as the pinned successor-load trace reads
        # through one.
        if type(node) is not Node:
            raise ValueError("node must be an exact Node: %r" % (node,))
        string = _field(node, "string", "node")
        if not isinstance(string, StringField):
            raise ValueError("string must be a StringField: %r"
                             % (string,))
        # Refuse deleted modelled slots before any event for
        # this subtree is emitted; the values themselves are
        # re-read at emit time, preserving the successor-load
        # order pinned above.
        for slot in ("name", "child", "next"):
            _field(node, slot, "node")
        if id(node) in seen:
            raise ValueError("cyclic tree: node %r revisited"
                             % _field(node, "name", "node"))
        seen.add(id(node))
        stack.append(("emit", node))
        stack.append(("chain", _field(node, "child", "node")))
    return events


def node_order(head):
    """Just the node-delete order for a chain."""
    return [name for kind, name, _size in destroy_chain(head)
            if kind == "node"]
