"""Python model of the node #115 two-collection element destroy at 0x5d5e860.

The routine takes one object pointer in rdi and returns void. It
destroys two collections of 0x3f0-byte elements that live on the
same object, in two phases, and writes nothing else:

Phase A -- counted drain, in reverse. The count is the qword at
obj+0x00 and the base is the qword at obj+0x1f88. While the count
is nonzero, the routine decrements the stored count first, then
destroys the element at base + (count - 1) * 0x3f0. The stride
computation in the bytes is (count - 1) * 64 - (count - 1), then
times 16, which is (count - 1) * 0x3f0. So element count-1 is
destroyed first and element 0 last, and the stored count ends at
0. The counted base buffer itself is never freed.

Phase B -- range destroy, forward. The begin pointer is the qword
at obj+0x1f90 and the end pointer the qword at obj+0x1f98, both
read once at phase entry. If begin == end nothing is destroyed
and the routine returns. Otherwise each element from begin,
advancing by 0x3f0, is destroyed until the cursor equals end,
and then begin is stored into obj+0x1f98, so the range is left
empty (end = begin). The range storage itself is never freed,
and the object itself is never deleted.

Per element, the field sequence is the one open PR #2421 pins for
a single object (same offsets, same order), reproduced here
because it is literally this routine's loop body in both phases:
three string fields (+0x3b8, +0x398, +0x368), two tree lists
(+0x318, then +0x2e8), then fifteen string fields in descending
offset order (+0x2b8 down to +0x00).

Per tree list the routine walks the +0x10 chain inline: per node,
the child list at node+0x18 is handed to the 0x5d4cfd0 teardown
(pinned by open PR #2409, referenced here, not re-claimed), then
string B is disposed, string A is disposed, the node is deleted
with size 0x60, and the walk advances to the +0x10 successor
loaded before the node's own deletes. A null list head destroys
nothing.

A string field is a std::string-shaped triple: pointer at +X,
size at +X+0x08, capacity-or-inline at +X+0x10. It is inline
exactly when its stored pointer equals the address of its own
capacity/inline slot; a heap string is freed as
delete(ptr, capacity + 1). For the element's +0x00 field the
inline case rejoins the loop-head count test through a separate
tail block (0x5d5ef50) while the heap case deletes then rejoins
it directly; both paths are the same loop test.

The model raises ValueError on a missing field, a cyclic tree,
a dangling (unknown) node reference, a counted collection whose
element list length differs from its count, a nonzero count with
no counted base, or a nonzero range with no range begin; the
binary would dereference or loop on such inputs instead. It also
refuses an element slot or heap string field that appears twice
(across the two collections, two offsets, or a node's two strings):
one modelled slot/allocation cannot be destroyed twice. Inline
fields own no allocation, so sharing one stays a no-op.
"""

STRINGS_BEFORE_TREES = (0x3B8, 0x398, 0x368)
TREE_OFFSETS = (0x318, 0x2E8)
STRINGS_AFTER_TREES = (0x2B8, 0x298, 0x278, 0x258, 0x238, 0x218,
                       0x1F8, 0x1D8, 0x1B8, 0x198, 0x178, 0x158,
                       0x40, 0x20, 0x00)
STRING_OFFSETS = STRINGS_BEFORE_TREES + STRINGS_AFTER_TREES
ELEMENT_STRIDE = 0x3F0
NODE_SIZE = 0x60


MASK64 = (1 << 64) - 1


def _null_to_none(value):
    """Treat a zero 64-bit pointer qword (exact int, bool refused) as null.
    0x5d5e860 tests tree heads at 0x5d5e916/0x5d5e97f, next at 0x5d5e969,
    and passes child (+0x18) to 0x5d4cfd0 (test %rdi,%rdi; je)."""
    if value is None or (type(value) is int and (value & MASK64) == 0):
        return None
    return value


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _field(obj, name):
    # A modelled field deleted after construction is a missing
    # field: the module contract raises ValueError for it, so
    # refuse here instead of crashing raw with AttributeError
    # on the attribute read. Only an exact str key in the
    # instance dict is the stored field.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("missing field %r" % name)


class StringField:
    """A std::string-shaped field: 'inline' or 'heap' with capacity."""

    def __init__(self, kind, capacity=0):
        if type(kind) is not str or kind not in ("inline", "heap"):
            raise ValueError("bad string kind")
        self.kind = kind
        self.capacity = capacity

    def delete_size(self):
        kind = _field(self, "kind")
        if type(kind) is not str or kind not in ("inline", "heap"):
            raise ValueError("bad string kind")
        if kind != "heap":
            return None
        return (_qword(_field(self, "capacity"),
                       "string capacity") + 1) & MASK64


class Node:
    """One 0x60-byte tree node. `label` only identifies deletes."""

    def __init__(self, label, child=None, nxt=None, str_a=None, str_b=None):
        self.label = label
        self.child = child
        self.next = nxt
        self.str_a = str_a if str_a is not None else StringField("inline")
        self.str_b = str_b if str_b is not None else StringField("inline")


def _check_string(field, seen_heap):
    if type(field) is not StringField:
        raise ValueError("bad string field")
    if field.delete_size() is not None:
        # A heap field is one allocation: the same field object at
        # two offsets (or as a node's strings A and B) would emit
        # its sized delete twice. Inline fields delete nothing.
        if id(field) in seen_heap:
            raise ValueError("heap string field destroyed twice")
        seen_heap.add(id(field))


def _check_list(head, seen, seen_heap):
    # Iterative frame walk, recursive order preserved exactly
    # (node, child list, string B, string A, successor): one
    # Python frame per child level meant a deep child chain
    # died with RecursionError instead of being validated.
    stack = [(head, False)]
    while stack:
        node, expanded = stack.pop()
        node = _null_to_none(node)
        if node is None:
            continue
        if not expanded:
            if type(node) is not Node:
                raise ValueError("dangling node reference")
            if id(node) in seen:
                raise ValueError("cyclic tree at node")
            if type(_field(node, "label")) is not str:
                raise ValueError("node label must be a string")
            seen.add(id(node))
            stack.append((node, True))
            stack.append((_field(node, "child"), False))
            continue
        _check_string(_field(node, "str_b"), seen_heap)
        _check_string(_field(node, "str_a"), seen_heap)
        stack.append((_field(node, "next"), False))


def _check_element(element, seen, seen_elements, seen_heap):
    # Exact str keys only: set equality alone lets a str subclass
    # key hash-equal "trees"/"strings" without being either name,
    # the dict-key aliasing the shapes-read-exactly contract refuses
    # (the offset dicts below already require exact int keys).
    if type(element) is not dict or set(element) != {"trees", "strings"} \
            or any(type(key) is not str for key in element):
        raise ValueError("element must carry 'trees' and 'strings'")
    # One element dict is one 0x3f0 slot: filing the same slot in
    # both collections (or twice in one) destroys it twice, and
    # with node-free trees nothing else in the census notices.
    if id(element) in seen_elements:
        raise ValueError("element destroyed twice")
    seen_elements.add(id(element))
    if type(element["trees"]) is not dict or \
            set(element["trees"]) != set(TREE_OFFSETS) or \
            any(type(offset) is not int for offset in element["trees"]):
        raise ValueError("trees must carry exactly the two tree fields")
    if type(element["strings"]) is not dict or \
            set(element["strings"]) != set(STRING_OFFSETS) or \
            any(type(offset) is not int for offset in element["strings"]):
        raise ValueError("strings must carry exactly the eighteen "
                         "string fields")
    for offset in STRING_OFFSETS:
        _check_string(element["strings"][offset], seen_heap)
    for offset in TREE_OFFSETS:
        _check_list(element["trees"][offset], seen, seen_heap)


def _destroy_list(head, deletes, seen):
    # Iterative frame walk, recursive order preserved exactly
    # (child list, string B, string A, node, successor): a
    # deep child chain hit RecursionError part-way through,
    # leaving the rest of the tree undestroyed.
    stack = [(head, False)]
    while stack:
        node, expanded = stack.pop()
        node = _null_to_none(node)
        if node is None:
            continue
        if not expanded:
            if type(node) is not Node:
                raise ValueError("dangling node reference")
            if id(node) in seen:
                raise ValueError("cyclic tree at node")
            seen.add(id(node))
            stack.append((node, True))
            stack.append((_field(node, "child"), False))
            continue
        label = _field(node, "label")
        size = _field(node, "str_b").delete_size()
        if size is not None:
            deletes.append(("delete-string-B", label, size))
        size = _field(node, "str_a").delete_size()
        if size is not None:
            deletes.append(("delete-string-A", label, size))
        deletes.append(("delete-node", label, NODE_SIZE))
        stack.append((_field(node, "next"), False))


def _destroy_element(element, deletes, seen):
    for offset in STRINGS_BEFORE_TREES:
        size = element["strings"][offset].delete_size()
        if size is not None:
            deletes.append(("delete-string", "%#x" % offset, size))
    for offset in TREE_OFFSETS:
        _destroy_list(element["trees"][offset], deletes, seen)
    for offset in STRINGS_AFTER_TREES:
        size = element["strings"][offset].delete_size()
        if size is not None:
            deletes.append(("delete-string", "%#x" % offset, size))


def destroy_counted_and_range(obj):
    """Return the ordered delete list for one 0x5d5e860 run.

    obj is a dict with "count" (int), "counted_base_present"
    (bool), "counted_elements" (list, index order 0..count-1),
    "range_begin_present" (bool) and "range_elements" (list, in
    forward order). Shapes are read exactly (no subclass or
    dict-key aliasing) and both collections are validated before
    any delete is emitted. The input is not mutated. The returned list
    ends with ("reset-range-end", "begin") exactly when the range
    was non-empty, matching the store at 0x5d5ef39; no storage
    delete and no object delete ever appear.
    """
    if type(obj) is not dict or set(obj) != {
            "count", "counted_base_present", "counted_elements",
            "range_begin_present", "range_elements"} \
            or any(type(key) is not str for key in obj):
        raise ValueError("obj must carry 'count', 'counted_base_present', "
                         "'counted_elements', 'range_begin_present' and "
                         "'range_elements'")
    count = obj["count"]
    counted = obj["counted_elements"]
    ranged = obj["range_elements"]
    count = _qword(count, "count")
    if type(counted) is not list or len(counted) != count:
        raise ValueError("counted element list length must equal count")
    if type(ranged) is not list:
        raise ValueError("range elements must be a list")
    if type(obj["counted_base_present"]) is not bool or \
            type(obj["range_begin_present"]) is not bool:
        raise ValueError("base/begin presence must be exact bools")
    if count > 0 and not obj["counted_base_present"]:
        raise ValueError("nonzero count with no counted base")
    if ranged and not obj["range_begin_present"]:
        raise ValueError("nonzero range with no range begin")
    seen = set()
    seen_elements = set()
    seen_heap = set()
    for element in counted:
        _check_element(element, seen, seen_elements, seen_heap)
    for element in ranged:
        _check_element(element, seen, seen_elements, seen_heap)
    deletes = []
    seen = set()
    for index in range(count - 1, -1, -1):
        _destroy_element(counted[index], deletes, seen)
    for element in ranged:
        _destroy_element(element, deletes, seen)
    if ranged:
        deletes.append(("reset-range-end", "begin"))
    return deletes
