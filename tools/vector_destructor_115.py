"""Python model of the node #115 vector destructor at 0x5d5e220.

The routine takes one vector pointer in rdi and returns void. The
vector triple is begin at obj+0x00, end at obj+0x08, capacity-end
at obj+0x10. It destroys every element in [begin, end) in order,
advancing by 0x3f0 per element, then frees the storage itself. It
writes nothing itself and never deletes the vector object itself.

Per element, the field sequence is the one open PR #2421 pins for
a single object (same offsets, same order), reproduced here
because it is literally this routine's loop body: three string
fields (+0x3b8, +0x398, +0x368), two tree lists (+0x318, then
+0x2e8), then fifteen string fields in descending offset order
(+0x2b8 down to +0x00).

Per tree list the routine walks the +0x10 chain inline: per node,
the child list at node+0x18 is handed to the 0x5d4cfd0 teardown
(pinned by open PR #2409, referenced here, not re-claimed), then
string B is disposed, string A is disposed, the node is deleted
with size 0x60, and the walk advances to the +0x10 successor
loaded before the node's own deletes. A null list head destroys
nothing. The teardown's own destroy order is the same rule
applied to the child list, so one recursive destroy function
models both levels.

A string field is a std::string-shaped triple: pointer at +X,
size at +X+0x08, capacity-or-inline at +X+0x10. It is inline
exactly when its stored pointer equals the address of its own
capacity/inline slot; a heap string is freed as
delete(ptr, capacity + 1).

Tail: if begin is null the routine returns with no further
effect. Otherwise it tail-jumps to operator delete with
(begin, capacity_end - begin) — the full allocation byte count,
not the element count times 0x3f0.

The model raises ValueError on a missing field, a cyclic tree,
a heap string field aliased into two slots (one buffer, two
sized deletes), or a dangling (unknown) node reference, and on
a vector whose
begin is null while elements are present; the binary would
dereference or loop on such inputs instead.
"""

from decimal import Decimal
from fractions import Fraction

MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _is_null_qword(value):
    """Null test for the node pointer qwords (list heads, +0x18
    child, +0x10 next): `test %rbp,%rbp` at 0x5d5e2b0/0x5d5e317 on
    the heads, `test %r14,%r14` at 0x5d5e303/0x5d5e36a on +0x10,
    and `test %rdi,%rdi` at 0x5d4cfd0 on the +0x18 child.
    """
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque pointer token: False, 0.0 and
    # Decimal(0) hash/compare as the null qword yet read as a
    # live pointer (cf. sibling_driver_115._is_null_qword and
    # two_flag_lazy_init_115._is_null_ptr). Refuse them.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("pointer qword is not an exact integer: %r"
                         % (value,))
    return value is None or (type(value) is int and (value & MASK64) == 0)


STRINGS_BEFORE_TREES = (0x3B8, 0x398, 0x368)
TREE_OFFSETS = (0x318, 0x2E8)
STRINGS_AFTER_TREES = (0x2B8, 0x298, 0x278, 0x258, 0x238, 0x218,
                       0x1F8, 0x1D8, 0x1B8, 0x198, 0x178, 0x158,
                       0x40, 0x20, 0x00)
STRING_OFFSETS = STRINGS_BEFORE_TREES + STRINGS_AFTER_TREES
ELEMENT_STRIDE = 0x3F0
NODE_SIZE = 0x60


def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: direct attribute lookup also found a str-subclass
    # key hash-equal to the field name, so the model read a
    # key that is not the documented field name. A missing or
    # respelled field keeps the missing-field ValueError; a
    # field on an arm that never reads it stays unread.
    state = object.__getattribute__(obj, "__dict__") \
        if hasattr(obj, "__dict__") else None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r"
                     % (type(obj).__name__, name)) from None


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
        return (_qword("capacity", _field(self, "capacity")) + 1) & MASK64


class Node:
    """One 0x60-byte tree node. `label` only identifies deletes."""

    def __init__(self, label, child=None, nxt=None, str_a=None, str_b=None):
        self.label = label
        self.child = child
        self.next = nxt
        self.str_a = str_a if str_a is not None else StringField("inline")
        self.str_b = str_b if str_b is not None else StringField("inline")


def _check_string(field, seen_strings):
    if type(field) is not StringField:
        raise ValueError("bad string field")
    field.delete_size()
    if _field(field, "kind") == "heap":
        # One heap field object is one owned buffer at one
        # offset: the same object in a second slot (another
        # offset, element, or node string) would emit a second
        # sized delete of that buffer. Nodes are already
        # censused by identity above; heap strings must be too.
        if id(field) in seen_strings:
            raise ValueError("heap string field aliased into "
                             "two slots")
        seen_strings.add(id(field))


def _check_list(head, seen, seen_strings):
    # Explicit stack instead of recursion on the child chain:
    # a child chain a few hundred nodes deep died with
    # RecursionError during validation, before any delete was
    # modelled, while the host walk has no such depth bound.
    # (node, expanded): an unexpanded node is validated and
    # queues its string checks under its child chain, then
    # moves to the next sibling, exactly as the recursive
    # form ordered them.
    stack = [(head, False)]
    while stack:
        node, expanded = stack.pop()
        if _is_null_qword(node):
            continue
        if expanded:
            _check_string(_field(node, "str_b"), seen_strings)
            _check_string(_field(node, "str_a"), seen_strings)
            stack.append((_field(node, "next"), False))
            continue
        if type(node) is not Node:
            raise ValueError("dangling node reference")
        if id(node) in seen:
            raise ValueError("cyclic tree at node")
        if type(_field(node, "label")) is not str:
            raise ValueError("node label must be a string")
        seen.add(id(node))
        stack.append((node, True))
        stack.append((_field(node, "child"), False))


def _check_element(element, seen, seen_strings):
    if (type(element) is not dict or any(type(k) is not str for k in element)
            or set(element) != {"trees", "strings"}):
        raise ValueError("element must carry 'trees' and 'strings'")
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
        _check_string(element["strings"][offset], seen_strings)
    for offset in TREE_OFFSETS:
        _check_list(element["trees"][offset], seen, seen_strings)


def _destroy_list(head, deletes, seen):
    # Explicit stack instead of recursion on the child chain,
    # for the same reason as _check_list: a deep child chain
    # raised RecursionError part-way through the deletes.
    # (node, expanded) keeps child subtree, strings, node,
    # next sibling order at any depth.
    stack = [(head, False)]
    while stack:
        node, expanded = stack.pop()
        if _is_null_qword(node):
            continue
        if expanded:
            size = _field(node, "str_b").delete_size()
            if size is not None:
                deletes.append(
                    ("delete-string-B", _field(node, "label"), size))
            size = _field(node, "str_a").delete_size()
            if size is not None:
                deletes.append(
                    ("delete-string-A", _field(node, "label"), size))
            deletes.append(
                ("delete-node", _field(node, "label"), NODE_SIZE))
            stack.append((_field(node, "next"), False))
            continue
        if type(node) is not Node:
            raise ValueError("dangling node reference")
        if id(node) in seen:
            raise ValueError("cyclic tree at node")
        seen.add(id(node))
        stack.append((node, True))
        stack.append((_field(node, "child"), False))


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


def destroy_vector(vector):
    """Return the ordered delete list for one vector destructor run.

    vector is a dict with "begin_present" (bool), "elements" (list
    of element dicts, in order) and "capacity_bytes" (int, the
    capacity_end - begin byte count; required when begin is
    present, ignored when it is not). The input is not mutated.
    """
    if (type(vector) is not dict or any(type(k) is not str for k in vector)
            or set(vector) != {"begin_present", "elements", "capacity_bytes"}):
        raise ValueError("vector must carry 'begin_present', "
                         "'elements' and 'capacity_bytes'")
    elements = vector["elements"]
    if type(elements) is not list:
        raise ValueError("elements must be a list")
    if type(vector["begin_present"]) is not bool:
        raise ValueError("begin presence must be an exact bool")
    if not vector["begin_present"]:
        if elements:
            raise ValueError("null begin with a nonzero range")
        return []
    capacity_bytes = _qword("capacity_bytes", vector["capacity_bytes"])
    if capacity_bytes < len(elements) * ELEMENT_STRIDE:
        raise ValueError("bad capacity_bytes %r"
                         % (vector["capacity_bytes"],))
    seen = set()
    seen_strings = set()
    for element in elements:
        _check_element(element, seen, seen_strings)
    deletes = []
    seen = set()
    for element in elements:
        _destroy_element(element, deletes, seen)
    deletes.append(("delete-storage", capacity_bytes))
    return deletes
