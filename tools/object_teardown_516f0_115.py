"""Python model of node #115 routine 0x5d516f0 (RE-001 object teardown).

The routine takes an object pointer and returns nothing. It frees the
object's heap members in a fixed order through a sized delete, and it
never frees the object itself. The model records each free as an
operation instead of freeing memory: ("delete", pointer, size) for a
sized-delete call, and ("teardown_call", value) for the internal
callee 0x5d4c8d0, which is pinned by call shape only.

A string is (pointer, capacity, is_heap): heap form frees
(pointer, capacity + 1); short form frees nothing. A buffer is
(begin, end) with begin None meaning null: null begin frees nothing,
otherwise it frees (begin, end - begin). Loop elements and records
are plain dicts keyed by member offset; the linked list is a chain
of Node objects carrying a pointer token, a teardown argument
(field_18) and a successor.
"""


MASK64 = (1 << 64) - 1


def _null_to_none(value):
    """Treat a zero 64-bit pointer qword (exact int, bool refused) as null.
    0x5d516f0 tests the +0xa8 chain head and next links with 64-bit test."""
    if value is None or (type(value) is int and (value & MASK64) == 0):
        return None
    return value


def _qword(name, value):
    """Read a capacity/pointer field at native qword width."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _field(obj, name):
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # attribute lookup, so the model read a key that is not the
    # documented field. A missing or respelled field keeps the
    # missing-field ValueError; fields on arms that never read
    # them, and unrelated extra keys, stay unread.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        raise ValueError("%s is missing field %r" % (type(obj).__name__, name)) from None
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("%s is missing field %r" % (type(obj).__name__, name))
    return state[name]


class String:
    """A string member: heap form carries (pointer, capacity)."""

    def __init__(self, pointer, capacity, is_heap):
        self.pointer = pointer
        self.capacity = capacity
        self.is_heap = is_heap


class Node:
    """A node of the +0xa8 list: pointer token, field_18, successor."""

    def __init__(self, pointer, field_18, nxt=None):
        self.pointer = pointer
        self.field_18 = field_18
        self.next = nxt


def _read_string(name, string):
    """Snapshot one string member; return its delete op or None.

    The shape is read exactly: a plain String whose is_heap flag is a
    plain bool. A heap string's pointer and capacity are qwords. A
    short string's pointer and capacity are never read by the
    routine, so they stay unread here too.
    """
    if type(string) is not String:
        raise ValueError("%s is not a String" % name)
    is_heap = _field(string, "is_heap")
    if type(is_heap) is not bool:
        raise ValueError("%s.is_heap is not a bool" % name)
    if not is_heap:
        return None
    pointer = _qword(name + ".pointer", _field(string, "pointer"))
    if pointer == 0:
        # A heap string owns a heap buffer: a pointer reading
        # as null at qword width (0 or a wide zero) is the
        # short/null spelling, not a buffer to sized-delete
        # with capacity + 1 bytes. (None already refuses as a
        # non-qword above; the numeric null must not slip past
        # it into a delete of the null pointer.)
        raise ValueError("%s heap pointer is null" % name)
    size = (_qword(name + ".capacity",
                   _field(string, "capacity")) + 1) & MASK64
    return ("delete", pointer, size)


def _read_buffer(name, buf):
    """Snapshot one (begin, end) buffer; return its delete op or None.

    The buffer must be a plain 2-tuple. A null begin (None, or a
    begin that reads as null at qword width) frees nothing and the
    end load is skipped, so end stays unread on that arm.
    """
    if type(buf) is not tuple or len(buf) != 2:
        raise ValueError("%s is not a (begin, end) tuple" % name)
    begin, end = buf
    if begin is None:
        return None
    begin = _qword(name + ".begin", begin)
    if begin == 0:
        return None  # reads as null: the end load is skipped
    end = _qword(name + ".end", end)
    return ("delete", begin, (end - begin) & MASK64)


def _members(name, mapping, required):
    """Read the required members of a plain dict under plain-str keys.

    Extra members are never read and stay unread.
    """
    if type(mapping) is not dict:
        raise ValueError("%s is not a plain dict" % name)
    for key in mapping:
        if key in required and type(key) is not str:
            raise ValueError(
                "%s key is not a plain str" % name)
    members = {}
    for key in required:
        if key not in mapping:
            raise ValueError("%s is missing %r" % (name, key))
        members[key] = mapping[key]
    return members


def _read_elements(name, elements, string_keys, ops):
    """Snapshot one element/record vector, appending delete ops."""
    if type(elements) is not list:
        raise ValueError("%s is not a plain list" % name)
    for index, element in enumerate(elements):
        label = "%s[%d]" % (name, index)
        members = _members(label, element, string_keys)
        for key in string_keys:
            op = _read_string(label + "." + key, members[key])
            if op is not None:
                ops.append(op)


def _read_chain(name, node, ops):
    """Snapshot the +0xa8 list exactly, appending ops in native order.

    Every node must be a plain Node with a qword pointer token,
    visited exactly once (no sharing, no cycles); field_18 is passed
    to the callee as-is, pinned by call shape only.
    """
    seen = set()
    node = _null_to_none(node)
    while node is not None:
        if type(node) is not Node:
            raise ValueError("%s node is not a Node" % name)
        if id(node) in seen:
            raise ValueError("%s chain revisits a node: %r" % (name, node))
        seen.add(id(node))
        pointer = _qword(name + ".pointer", _field(node, "pointer"))
        if pointer == 0:
            # The node exists in the chain, so its pointer
            # token is its address: a token reading as null
            # would emit a sized delete of the null pointer
            # for a node the walk just visited.
            raise ValueError("%s node pointer is null" % name)
        field_18 = _field(node, "field_18")
        nxt = _field(node, "next")
        ops.append(("teardown_call", field_18))
        ops.append(("delete", pointer, 0x30))
        node = _null_to_none(nxt)


_REQUIRED = ("str_160", "str_138", "buf_110", "buf_f8", "elems_e0",
             "buf_e0", "records_c8", "buf_c8", "list_a8", "elems_80",
             "buf_80", "str_28", "str_08")


def object_teardown(obj):
    """Run the ten phases of 0x5d516f0 over obj; return the op list.

    The object must be a plain dict carrying every member the routine
    reads under a plain-str key; extra members are never read and
    stay unread. Every shape is read exactly while the op list is
    built, so a malformed member is refused with ValueError and no
    partial op list escapes.
    """
    members = _members("obj", obj, _REQUIRED)
    ops = []

    def add(op):
        if op is not None:
            ops.append(op)

    add(_read_string("str_160", members["str_160"]))
    add(_read_string("str_138", members["str_138"]))
    add(_read_buffer("buf_110", members["buf_110"]))
    add(_read_buffer("buf_f8", members["buf_f8"]))
    _read_elements("elems_e0", members["elems_e0"],
                   ("str_38", "str_18"), ops)
    add(_read_buffer("buf_e0", members["buf_e0"]))
    _read_elements("records_c8", members["records_c8"],
                   ("str_100", "str_e0", "str_50", "str_30"), ops)
    add(_read_buffer("buf_c8", members["buf_c8"]))
    _read_chain("list_a8", members["list_a8"], ops)
    _read_elements("elems_80", members["elems_80"], ("str_08",), ops)
    add(_read_buffer("buf_80", members["buf_80"]))
    add(_read_string("str_28", members["str_28"]))
    add(_read_string("str_08", members["str_08"]))
    # Every sized delete in the ten phases frees a distinct
    # allocation: the same pointer spelled by two members
    # (a heap string and a buffer, two strings, an element
    # string and a chain node, ...) was sized-deleted twice,
    # once per phase that named it. Census the delete
    # pointers and refuse a repeat before the op list escapes.
    seen = set()
    for op in ops:
        if op[0] != "delete":
            continue
        if op[1] in seen:
            raise ValueError(
                "same allocation sized-deleted twice: %#x" % op[1])
        seen.add(op[1])
    return ops


def empty_obj():
    """An object with every member short-form, null or empty."""
    short = lambda: String(None, 0, False)
    return {
        "str_160": short(),
        "str_138": short(),
        "buf_110": (None, 0),
        "buf_f8": (None, 0),
        "elems_e0": [],
        "buf_e0": (None, 0),
        "records_c8": [],
        "buf_c8": (None, 0),
        "list_a8": None,
        "elems_80": [],
        "buf_80": (None, 0),
        "str_28": short(),
        "str_08": short(),
    }
