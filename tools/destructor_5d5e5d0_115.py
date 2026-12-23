"""Python model of the node #115 object destructor at 0x5d5e5d0.

The routine takes one object pointer in rdi and returns void. It
destroys, in order: three string fields (+0x3b8, +0x398, +0x368),
two tree lists through the 0x5d4cfd0 teardown (+0x318, then
+0x2e8), then fifteen string fields in descending offset order
(+0x2b8 down to +0x00). It writes nothing itself and never
deletes the object itself; every effect is an operator delete
or a call to the teardown (pinned by open PR #2409, referenced
here, not re-claimed).

Node layout (0x60 bytes, per #2409): tag dword at +0x00 (never
read by the teardown), link at +0x08 (never read by the
teardown), next sibling at +0x10, child-list head at +0x18,
string A at +0x20 (pointer +0x20, size +0x28,
capacity-or-inline +0x30), string B at +0x40 (pointer +0x40,
size +0x48, capacity-or-inline +0x50). A string is inline
exactly when its stored pointer equals the address of its own
capacity/inline slot; a heap string is freed as
delete(ptr, capacity + 1).

Teardown destroy order per list (per #2409): walk the +0x10
chain in order; per node, first destroy the whole list at its
+0x18 child head by the same rule, then dispose string B, then
string A, then delete the node itself with size 0x60. The
successor is loaded before the node's own deletes, so the chain
survives the free. A null list head destroys nothing.

The model raises ValueError on a missing field, a cyclic tree,
or a dangling (unknown) node reference, matching the binary's
unchecked dereferences only in the sense that such inputs have
no defined destroy order; the binary itself would dereference
or loop on them.
"""

MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


STRINGS_BEFORE_TREES = (0x3B8, 0x398, 0x368)
TREE_OFFSETS = (0x318, 0x2E8)
STRINGS_AFTER_TREES = (0x2B8, 0x298, 0x278, 0x258, 0x238, 0x218,
                       0x1F8, 0x1D8, 0x1B8, 0x198, 0x178, 0x158,
                       0x40, 0x20, 0x00)
STRING_OFFSETS = STRINGS_BEFORE_TREES + STRINGS_AFTER_TREES
NODE_SIZE = 0x60

def _pinned(name, expected):
    # STRINGS_BEFORE_TREES (+0x3b8/+0x398/+0x368),
    # TREE_OFFSETS (+0x318 then +0x2e8) and
    # STRINGS_AFTER_TREES (+0x2b8 down to +0x00)
    # are the phase order 0x5d5e5d0 destroys in,
    # STRING_OFFSETS their eighteen-field union
    # the shape check reads, NODE_SIZE the 0x60
    # sized node delete, and MASK64 the qword
    # mask a heap capacity wraps at before
    # capacity + 1: rebound or deleted, a field
    # moved across a tree phase, the trees walked
    # in another order or not at all, fields
    # dropped from the shape check, the node
    # delete sized another way, or a capacity
    # wrapped at another width.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('MASK64', (1 << 64) - 1)
    _pinned('STRINGS_BEFORE_TREES', (952, 920, 872))
    _pinned('TREE_OFFSETS', (792, 744))
    _pinned('STRINGS_AFTER_TREES', (696, 664, 632, 600, 568, 536, 504, 472, 440, 408, 376, 344, 64, 32, 0))
    _pinned('STRING_OFFSETS', (952,
 920,
 872,
 696,
 664,
 632,
 600,
 568,
 536,
 504,
 472,
 440,
 408,
 376,
 344,
 64,
 32,
 0))
    _pinned('NODE_SIZE', 0x60)




class StringField:
    """A std::string-shaped field: 'inline' or 'heap' with capacity."""

    def __init__(self, kind, capacity=0):
        if type(kind) is not str or kind not in ("inline", "heap"):
            raise ValueError("bad string kind")
        self.kind = kind
        self.capacity = capacity

    def delete_size(self):
        _pinned_constants()
        if type(self.kind) is not str or self.kind not in ("inline", "heap"):
            raise ValueError("bad string kind")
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


def _check_string(field, heap_seen=None):
    if type(field) is not StringField:
        raise ValueError("bad string field")
    field.delete_size()
    if heap_seen is not None and field.kind == "heap":
        # One heap field object models one owned buffer at one
        # offset; the same field in two slots (another offset,
        # or a node's string A/B) would emit its sized delete
        # twice. A shared inline field frees nothing.
        if id(field) in heap_seen:
            raise ValueError("heap string field aliased into two slots")
        heap_seen.add(id(field))


def _check_list(head, seen, heap_seen=None):
    node = head
    while node is not None:
        if type(node) is not Node:
            raise ValueError("dangling node reference")
        if id(node) in seen:
            raise ValueError("cyclic tree at node")
        if type(node.label) is not str:
            raise ValueError("node label must be a string")
        seen.add(id(node))
        _check_list(node.child, seen, heap_seen)
        _check_string(node.str_b, heap_seen)
        _check_string(node.str_a, heap_seen)
        node = node.next


def _destroy_list(head, deletes, seen):
    node = head
    while node is not None:
        if not isinstance(node, Node):
            raise ValueError("dangling node reference")
        if id(node) in seen:
            raise ValueError("cyclic tree at node")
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

    obj is a dict with keys "trees" (dict offset -> head Node or
    None, required for 0x318 and 0x2e8) and "strings" (dict offset
    -> StringField, required for all eighteen offsets). Shapes are read exactly
    (no subclass or dict-key aliasing) and the whole object is validated before
    any delete is emitted. The input is not mutated.
    """
    _pinned_constants()
    if (type(obj) is not dict or any(type(key) is not str for key in obj)
            or set(obj) != {"trees", "strings"}):
        raise ValueError("object must carry 'trees' and 'strings'")
    if type(obj["trees"]) is not dict or \
            set(obj["trees"]) != set(TREE_OFFSETS) or \
            any(type(offset) is not int for offset in obj["trees"]):
        raise ValueError("trees must carry exactly the two tree fields")
    if type(obj["strings"]) is not dict or \
            set(obj["strings"]) != set(STRING_OFFSETS) or \
            any(type(offset) is not int for offset in obj["strings"]):
        raise ValueError("strings must carry exactly the eighteen "
                         "string fields")
    heap_seen = set()
    for offset in STRING_OFFSETS:
        _check_string(obj["strings"][offset], heap_seen)
    seen = set()
    for offset in TREE_OFFSETS:
        _check_list(obj["trees"][offset], seen, heap_seen)
    deletes = []
    seen = set()
    for offset in STRINGS_BEFORE_TREES:
        size = obj["strings"][offset].delete_size()
        if size is not None:
            deletes.append(("delete-string", "%#x" % offset, size))
    for offset in TREE_OFFSETS:
        _destroy_list(obj["trees"][offset], deletes, seen)
    for offset in STRINGS_AFTER_TREES:
        size = obj["strings"][offset].delete_size()
        if size is not None:
            deletes.append(("delete-string", "%#x" % offset, size))
    return deletes
