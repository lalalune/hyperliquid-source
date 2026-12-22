"""Python model of the node #115 object destructor at 0x5d50170.

The routine takes one object pointer in rdi and returns void. It
destroys, in order: the 0x60-byte tree list at obj+0x288, the
0x60-byte tree list at obj+0x258, then twelve string fields in
descending offset order. It writes nothing itself and never
deletes the object itself; every effect is an operator delete
or a call to the 0x5d4cfd0 tree teardown (pinned by open PR
#2409, referenced here, not re-claimed).

Node layout (0x60 bytes, per #2409): tag dword at +0x00 (never
read here), link at +0x08 (never read here), next sibling at
+0x10, child-list head at +0x18, string A at +0x20 (pointer
+0x20, size +0x28, capacity-or-inline +0x30), string B at +0x40
(pointer +0x40, size +0x48, capacity-or-inline +0x50). A string
is inline exactly when its stored pointer equals the address
of its own capacity/inline slot; a heap string is freed as
delete(ptr, capacity + 1).

Tree destroy order per list: walk the +0x10 chain in order;
per node, first destroy the whole list at its +0x18 child head
by the same rule, then dispose string B, then string A, then
delete the node itself with size 0x60. The successor is loaded
before the node's own deletes, so the chain survives the free.
A null list head destroys nothing.

The model raises ValueError on a missing field, a cyclic tree,
or a dangling (unknown) node reference, matching the binary's
unchecked dereferences only in the sense that such inputs have
no defined destroy order; the binary itself would dereference
or loop on them.
"""

TREE_OFFSETS = (0x288, 0x258)
STRING_OFFSETS = (0x228, 0x208, 0x1E8, 0x1C8, 0x1A8, 0x188,
                  0x168, 0x148, 0x128, 0x108, 0xE8, 0xC8)
NODE_SIZE = 0x60


MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


class StringField:
    """A std::string-shaped field: 'inline' or 'heap' with capacity."""

    def __init__(self, kind, capacity=0):
        if type(kind) is not str or kind not in ("inline", "heap"):
            raise ValueError("bad string kind %r" % (kind,))
        self.kind = kind
        self.capacity = capacity

    def delete_size(self):
        # Exact slots only: a deleted kind/capacity slot crashed
        # raw with AttributeError, and an extra slot hid beside
        # the modelled string field.
        slots = self.__dict__
        if type(slots) is not dict or set(slots) != {"kind", "capacity"} \
                or any(type(key) is not str for key in slots):
            raise ValueError("string field slots are not exact")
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


def _check_string(field):
    if type(field) is not StringField:
        raise ValueError("bad string field %r" % (field,))
    field.delete_size()


def _check_list(head, seen):
    # Explicit stack, not recursion: the child chain can be
    # arbitrarily deep (the binary walks it with its own stack),
    # and a recursive walk died with a raw RecursionError on a
    # deep-but-valid tree instead of validating it. Continuations
    # preserve the order: child list, then strings B/A, then the
    # next sibling.
    stack = [head]
    while stack:
        item = stack.pop()
        if type(item) is tuple:
            _check_string(item[1].str_b)
            _check_string(item[1].str_a)
            continue
        node = item
        if node is None:
            continue
        if type(node) is not Node:
            raise ValueError("dangling node reference")
        # Exact slots only, checked before any slot is read: a
        # deleted child/next/string slot crashed raw with
        # AttributeError part-way through validation, and an
        # extra slot hid beside the modelled node.
        slots = node.__dict__
        if type(slots) is not dict or set(slots) != {
                "label", "child", "next", "str_a", "str_b"} or any(
                type(key) is not str for key in slots):
            raise ValueError("node slots are not exact")
        if id(node) in seen:
            raise ValueError("cyclic tree at node %r" % (node.label,))
        if type(node.label) is not str:
            raise ValueError("node label must be a string")
        seen.add(id(node))
        stack.append(node.next)
        stack.append(("strings", node))
        stack.append(node.child)


def _destroy_list(head, deletes, seen):
    # Explicit stack for the same reason as _check_list: a deep
    # child chain must delete deepest-first, not RecursionError.
    stack = [head]
    while stack:
        item = stack.pop()
        if type(item) is tuple:
            node = item[1]
            size = node.str_b.delete_size()
            if size is not None:
                deletes.append(("delete-string-B", node.label, size))
            size = node.str_a.delete_size()
            if size is not None:
                deletes.append(("delete-string-A", node.label, size))
            deletes.append(("delete-node", node.label, NODE_SIZE))
            continue
        node = item
        if node is None:
            continue
        if type(node) is not Node:
            raise ValueError("dangling node reference")
        if id(node) in seen:
            raise ValueError("cyclic tree at node %r" % (node.label,))
        seen.add(id(node))
        stack.append(node.next)
        stack.append(("finish", node))
        stack.append(node.child)


def destroy_object(obj):
    """Return the ordered delete list for one destructor run.

    obj is a dict with keys "trees" (dict offset -> head Node or
    None, required for 0x288 and 0x258) and "strings" (dict offset
    -> StringField, required for all twelve offsets). The input
    is not mutated. Shapes are read exactly and validated before any delete is emitted.
    """
    # Exact str keys: a str-subclass spelling of "trees"/"strings"
    # hash-equals the field name and passed the bare set compare,
    # unlike the exact-int offset keys checked just below.
    if type(obj) is not dict or set(obj) != {"trees", "strings"} or any(
            type(key) is not str for key in obj):
        raise ValueError("object must carry 'trees' and 'strings'")
    if type(obj["trees"]) is not dict or \
            set(obj["trees"]) != set(TREE_OFFSETS) or \
            any(type(offset) is not int for offset in obj["trees"]):
        raise ValueError("trees must carry exactly the two tree fields")
    if type(obj["strings"]) is not dict or \
            set(obj["strings"]) != set(STRING_OFFSETS) or \
            any(type(offset) is not int for offset in obj["strings"]):
        raise ValueError("strings must carry exactly the twelve "
                         "string fields")
    seen = set()
    for offset in TREE_OFFSETS:
        _check_list(obj["trees"][offset], seen)
    for offset in STRING_OFFSETS:
        _check_string(obj["strings"][offset])
    deletes = []
    seen = set()
    for offset in TREE_OFFSETS:
        _destroy_list(obj["trees"][offset], deletes, seen)
    for offset in STRING_OFFSETS:
        size = obj["strings"][offset].delete_size()
        if size is not None:
            deletes.append(("delete-string", "%#x" % offset, size))
    return deletes
