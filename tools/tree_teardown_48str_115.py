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

Net behaviour (the binary unrolls the first six child-chain levels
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
        # Read the triple exactly: bytes(int) would invent zero bytes,
        # a bytes subclass / bytearray / list would be silently copied,
        # and a truthy non-bool ``inline`` would pick the arm by
        # truthiness rather than by the slot value.
        if type(data) is not bytes:
            raise ValueError("string data must be exact bytes")
        if type(inline) is not bool:
            raise ValueError("inline must be an exact bool")
        self.data = data
        if inline:
            if capacity is not None:
                raise ValueError("inline string carries no capacity")
            self.inline = True
            self.capacity = None
        else:
            if capacity is None or _qword("capacity", capacity) < len(data):
                raise ValueError("heap string needs capacity >= length")
            self.inline = False
            self.capacity = capacity

    def _snapshot(self):
        """Re-read the triple exactly (fields may have been mutated
        after construction) and return (inline, capacity)."""
        if type(self.data) is not bytes:
            raise ValueError("string data must be exact bytes")
        if type(self.inline) is not bool:
            raise ValueError("inline must be an exact bool")
        if self.inline:
            if self.capacity is not None:
                raise ValueError("inline string carries no capacity")
            return True, None
        if self.capacity is None or \
                _qword("capacity", self.capacity) < len(self.data):
            raise ValueError("heap string needs capacity >= length")
        return False, self.capacity

    def dispose_size(self):
        """Delete size for the heap case, or None for inline."""
        inline, capacity = self._snapshot()
        if inline:
            return None
        return (_qword("capacity", capacity) + 1) & MASK64


class Node:
    """One 0x48-byte tree node. ``name`` is a test label only."""

    def __init__(self, name, string=None, child=None, next_=None):
        if type(name) is not str:
            raise ValueError("node name must be an exact string")
        if string is not None and type(string) is not StringField:
            raise ValueError("node string must be an exact StringField")
        for slot, value in (("child", child), ("next", next_)):
            if value is not None and type(value) is not Node:
                raise ValueError("%s must be None or an exact Node" % slot)
        self.name = name
        self.string = string if string is not None else StringField()
        self.child = child
        self.next = next_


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

    def destroy(node):
        while node is not None:
            # Read each node exactly and snapshot its slots once: a
            # duck-typed stand-in (or a Node/StringField subclass whose
            # properties or dispose_size lie between reads) must not be
            # walked, and fields mutated after construction are
            # re-checked rather than trusted.
            if type(node) is not Node:
                raise ValueError("chain entries must be exact Nodes")
            name, string, child, nxt = \
                node.name, node.string, node.child, node.next
            if type(name) is not str:
                raise ValueError("node name must be an exact string")
            if type(string) is not StringField:
                raise ValueError("node string must be an exact StringField")
            for slot, value in (("child", child), ("next", nxt)):
                if value is not None and type(value) is not Node:
                    raise ValueError(
                        "%s must be None or an exact Node" % slot)
            if id(node) in seen:
                raise ValueError("cyclic tree: node %r revisited" % name)
            seen.add(id(node))
            # nxt was loaded before any delete, as in the binary.
            destroy(child)
            events.append(("string", name, string.dispose_size()))
            events.append(("node", name, _DELETED_SIZE))
            node = nxt

    destroy(head)
    return events


def node_order(head):
    """Just the node-delete order for a chain."""
    return [name for kind, name, _size in destroy_chain(head)
            if kind == "node"]
