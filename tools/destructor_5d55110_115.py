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

from decimal import Decimal
from fractions import Fraction

MASK64 = (1 << 64) - 1


def _null_to_none(value):
    """Treat a zero 64-bit pointer qword (exact int, bool refused) as null.
    0x5d55110 tests +0x2c0 (0x5d5512e), +0x10 next (0x5d55181), and passes
    +0x2f0/+0x18 to 0x5d4cfd0 (test %rdi,%rdi; je)."""
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque pointer token: False, 0.0 and
    # Decimal(0) hash/compare as the null qword yet read as a
    # live pointer (cf. sibling_driver_115._is_null_qword and
    # two_flag_lazy_init_115._is_null_ptr). Refuse them.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("pointer qword is not an exact integer: %r"
                         % (value,))
    if value is None or (type(value) is int and (value & MASK64) == 0):
        return None
    return value


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _field(obj, name, what):
    # A modelled field deleted after construction is a missing
    # field like any other: refuse with ValueError (as the module
    # docstring promises) instead of crashing raw with
    # AttributeError on the field read.
    # Only an exact str key in the instance dict is the stored
    # slot: a str-subclass key hash-equals the documented name,
    # so __dict__[name] spelled label/child/next/str_a/str_b/
    # kind/capacity from a slot nobody stored under that name.
    state = obj.__dict__
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %s" % (what, name))


STRING_OFFSETS = (0x290, 0x270, 0x250, 0x230, 0x210, 0x1F0, 0x1D0,
                  0x1B0, 0x190, 0x170, 0x150, 0x130, 0x40, 0x20, 0x00)
NODE_SIZE = 0x60


class StringField:
    """A std::string-shaped field: 'inline' or 'heap' with capacity."""

    def __init__(self, kind, capacity=0):
        if type(kind) is not str or kind not in ("inline", "heap"):
            raise ValueError("bad string kind")
        self.kind = kind
        self.capacity = capacity

    def delete_size(self):
        kind = _field(self, "kind", "string field")
        if type(kind) is not str or kind not in ("inline", "heap"):
            raise ValueError("bad string kind")
        if kind != "heap":
            return None
        capacity = _field(self, "capacity", "string field")
        return (_qword("capacity", capacity) + 1) & MASK64


class Node:
    """One 0x60-byte tree node. `label` only identifies deletes."""

    def __init__(self, label, child=None, nxt=None, str_a=None, str_b=None):
        self.label = label
        self.child = child
        self.next = nxt
        self.str_a = str_a if str_a is not None else StringField("inline")
        self.str_b = str_b if str_b is not None else StringField("inline")


def _check_string(field, heap_ids=None):
    if type(field) is not StringField:
        raise ValueError("bad string field")
    size = field.delete_size()
    # One heap StringField spelled in two slots (two of the
    # fifteen fields, or a node's str_a/str_b, or a node field
    # and a top-level field) emitted its sized delete twice:
    # the modelled fields are distinct std::string objects, so
    # an aliased heap field is a double delete no destructor
    # run produces. Inline fields emit no delete and stay
    # shareable. Checked in the validation pass, before any
    # delete is emitted.
    if size is not None and heap_ids is not None:
        if id(field) in heap_ids:
            raise ValueError("aliased heap string field")
        heap_ids.add(id(field))
    return size


def _check_list(head, seen, heap_ids=None):
    # Explicit stack, not recursion on the child link: a child
    # chain deeper than Python's recursion limit used to raise
    # RecursionError during validation, so a well-formed deep
    # tree could not be destroyed at all. Entries are
    # ("list", head) to walk a chain and ("after", node) for the
    # string checks and successor that follow the child subtree,
    # preserving the recursive validation order exactly.
    stack = [("list", head)]
    while stack:
        kind, node = stack.pop()
        if kind == "after":
            _check_string(_field(node, "str_b", "node"), heap_ids)
            _check_string(_field(node, "str_a", "node"), heap_ids)
            stack.append(("list", _field(node, "next", "node")))
            continue
        node = _null_to_none(node)
        if node is None:
            continue
        if type(node) is not Node:
            raise ValueError("dangling node reference")
        label = _field(node, "label", "node")
        if id(node) in seen:
            raise ValueError("cyclic tree at node")
        if type(label) is not str:
            raise ValueError("node label must be a string")
        seen.add(id(node))
        stack.append(("after", node))
        stack.append(("list", _field(node, "child", "node")))


def _destroy_list(head, deletes, seen):
    # Same explicit-stack walk as _check_list: child subtree,
    # then string B, string A and the node itself, then the
    # successor -- without a recursion limit on child depth.
    stack = [("list", head)]
    while stack:
        kind, node = stack.pop()
        if kind == "after":
            label = _field(node, "label", "node")
            size = _field(node, "str_b", "node").delete_size()
            if size is not None:
                deletes.append(("delete-string-B", label, size))
            size = _field(node, "str_a", "node").delete_size()
            if size is not None:
                deletes.append(("delete-string-A", label, size))
            deletes.append(("delete-node", label, NODE_SIZE))
            stack.append(("list", _field(node, "next", "node")))
            continue
        node = _null_to_none(node)
        if node is None:
            continue
        if not isinstance(node, Node):
            raise ValueError("dangling node reference")
        if id(node) in seen:
            raise ValueError("cyclic tree at node")
        seen.add(id(node))
        stack.append(("after", node))
        stack.append(("list", _field(node, "child", "node")))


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
    heap_ids = set()
    for offset in STRING_OFFSETS:
        _check_string(obj["strings"][offset], heap_ids)
    seen = set()
    _check_list(obj["teardown_list"], seen, heap_ids)
    _check_list(obj["inline_list"], seen, heap_ids)
    deletes = []
    seen = set()
    _destroy_list(obj["teardown_list"], deletes, seen)
    _destroy_list(obj["inline_list"], deletes, seen)
    for offset in STRING_OFFSETS:
        size = obj["strings"][offset].delete_size()
        if size is not None:
            deletes.append(("delete-string", "%#x" % offset, size))
    return deletes
