"""Python model of the node #115 object destructor at 0x5d55110.

The routine takes one object pointer in rdi and returns void. It
writes nothing itself and never deletes the object itself.

Order, stated literally:
1. The tree list at obj+0x2f0 is handed whole to the 0x5d4cfd0
   teardown (site 0x5d55122; teardown semantics pinned by open
   PR #2409, referenced here, not re-claimed).
2. The tree list at obj+0x2c0 is walked inline with exactly the
   same per-node sequence: the child list at node+0x18 is handed
   to the teardown (site 0x5d55137), string B is disposed, string
   A is disposed, the node is deleted with size 0x60, and the
   walk advances to the +0x10 successor loaded before the node's
   own deletes. A null head destroys nothing.
3. Fifteen string fields, in descending offset order: +0x290,
   +0x270, +0x250, +0x230, +0x210, +0x1f0, +0x1d0, +0x1b0,
   +0x190, +0x170, +0x150, +0x130, +0x40, +0x20, +0x00. The last
   field reaches the operator delete PLT by tail jump (site
   0x5d55380) with identical effect.

A string field is a std::string-shaped triple: pointer at +X,
size at +X+0x08, capacity-or-inline at +X+0x10. It is inline
exactly when its stored pointer equals the address of its own
capacity/inline slot; a heap string is freed as
delete(ptr, capacity + 1). The binary never reads a string
field's size for the delete.

The model raises ValueError on a missing field, a cyclic tree,
or a dangling (unknown) node reference; the binary would loop
or dereference on such inputs instead.
"""

MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


STRING_OFFSETS = (0x290, 0x270, 0x250, 0x230, 0x210, 0x1F0, 0x1D0,
                  0x1B0, 0x190, 0x170, 0x150, 0x130, 0x40, 0x20, 0x00)
NODE_SIZE = 0x60


class StringField:
    """A std::string-shaped field: 'inline' or 'heap' with capacity."""

    def __init__(self, kind, capacity=0):
        if type(kind) is not str or kind not in ("inline", "heap"):
            raise ValueError("bad string kind %r" % (kind,))
        self.kind = kind
        self.capacity = capacity

    def delete_size(self):
        if type(self.kind) is not str or self.kind not in ("inline", "heap"):
            raise ValueError("bad string kind %r" % (self.kind,))
        if self.kind != "heap":
            return None
        return (_qword("capacity", self.capacity) + 1) & MASK64


class Node:
    """One 0x60-byte tree node. `label` only identifies deletes."""

    def __init__(self, label, child=None, nxt=None, str_a=None, str_b=None):
        self.label = label
        self.child = child
        self.next = nxt
        self.str_a = str_a if str_a is not None else StringField("inline")
        self.str_b = str_b if str_b is not None else StringField("inline")


def _exact_slots(obj, slots, label):
    """Read a record's slots exactly: a plain __dict__ carrying
    exactly the slots the destructor reads. A missing slot used
    to raise AttributeError mid-validation and an extra slot is
    not part of the record the binary walks."""
    state = object.__getattribute__(obj, "__dict__")
    if type(state) is not dict or set(state) != slots \
            or any(type(key) is not str for key in state):
        raise ValueError("%s slots are not exact: %r" % (label, obj))
    return state


def _check_string(field):
    if type(field) is not StringField:
        raise ValueError("bad string field %r" % (field,))
    _exact_slots(field, {"kind", "capacity"}, "string field")
    field.delete_size()


def _check_list(head, seen):
    node = head
    while node is not None:
        if type(node) is not Node:
            raise ValueError("dangling node reference")
        _exact_slots(node,
                     {"label", "child", "next", "str_a", "str_b"},
                     "node")
        if id(node) in seen:
            raise ValueError("cyclic tree at node %r" % (node.label,))
        if type(node.label) is not str:
            raise ValueError("node label must be a string")
        seen.add(id(node))
        _check_list(node.child, seen)
        _check_string(node.str_b)
        _check_string(node.str_a)
        node = node.next


def _destroy_list(head, deletes, seen):
    node = head
    while node is not None:
        if not isinstance(node, Node):
            raise ValueError("dangling node reference")
        if id(node) in seen:
            raise ValueError("cyclic tree at node %r" % (node.label,))
        seen.add(id(node))
        _destroy_list(node.child, deletes, seen)
        size = node.str_b.delete_size()
        if size is not None:
            deletes.append(("delete-string-B", node.label, size))
        size = node.str_a.delete_size()
        if size is not None:
            deletes.append(("delete-string-A", node.label, size))
        deletes.append(("delete-node", node.label, NODE_SIZE))
        node = node.next


def destroy_object(obj):
    """Return the ordered delete list for one destructor run.

    obj is a dict with "teardown_list" (head Node or None),
    "inline_list" (head Node or None) and "strings" (dict
    offset -> StringField for all fifteen offsets). Shapes are read exactly
    (no subclass or dict-key aliasing) and the whole object is validated before
    any delete is emitted. The input is not mutated.
    """
    if (type(obj) is not dict or any(type(key) is not str for key in obj)
            or set(obj) != {"teardown_list", "inline_list", "strings"}):
        raise ValueError("object must carry 'teardown_list', "
                         "'inline_list' and 'strings'")
    if type(obj["strings"]) is not dict or \
            set(obj["strings"]) != set(STRING_OFFSETS) or \
            any(type(offset) is not int for offset in obj["strings"]):
        raise ValueError("strings must carry exactly the fifteen "
                         "string fields")
    for offset in STRING_OFFSETS:
        _check_string(obj["strings"][offset])
    seen = set()
    _check_list(obj["teardown_list"], seen)
    _check_list(obj["inline_list"], seen)
    deletes = []
    seen = set()
    _destroy_list(obj["teardown_list"], deletes, seen)
    _destroy_list(obj["inline_list"], deletes, seen)
    for offset in STRING_OFFSETS:
        size = obj["strings"][offset].delete_size()
        if size is not None:
            deletes.append(("delete-string", "%#x" % offset, size))
    return deletes
