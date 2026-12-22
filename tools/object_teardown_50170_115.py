"""Python model of node #115 routine 0x5d50170 (RE-001 object teardown).

The routine takes an object pointer and returns nothing. It frees the
object's heap members in a fixed order through a sized delete, and it
never frees the object itself. The model records each free as an
operation instead of freeing memory: ("delete", pointer, size) for a
sized-delete call, and ("call", value) for the internal callee
0x5d4cfd0, which is pinned by call shape only.

A string is (pointer, capacity, is_heap): heap form frees
(pointer, capacity + 1); short form frees nothing. A chain node
carries a pointer token, the callee argument (field_18), its two
strings (fields +0x40 and +0x20) and a successor; each node is freed
with size 0x60 after its strings.
"""

MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


class String:
    """A string member: heap form carries (pointer, capacity)."""

    def __init__(self, pointer, capacity, is_heap):
        self.pointer = pointer
        self.capacity = capacity
        self.is_heap = is_heap


class Node:
    """A node of either chain: pointer token, field_18, strings, successor."""

    def __init__(self, pointer, field_18, str_40, str_20, nxt=None):
        self.pointer = pointer
        self.field_18 = field_18
        self.str_40 = str_40
        self.str_20 = str_20
        self.next = nxt


def _field(obj, field):
    # A deleted modelled field crashed raw with AttributeError
    # instead of refusing; unread fields stay unread below.
    # Only an exact str key in the instance dict is the stored
    # field: getattr also spelled a deleted field through a
    # class attribute, and found a str-subclass dict key through
    # hash equality, so teardown freed members nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == field:
                return state[key]
    raise ValueError("%s is missing field %r"
                     % (type(obj).__name__, field))


def _claim_delete(freed, name, pointer, size):
    # Identity checks alone do not stop a double free: distinct
    # modelled members can carry the same nonzero pointer token
    # (after qword wrapping), or partially overlapping ranges,
    # and teardown would sized-delete those bytes twice. Claim
    # each deleted [pointer, pointer+size) range once and refuse
    # any new range intersecting an already-claimed one.
    if not size:
        return
    # Normalise at qword width: a range whose end passes 2**64
    # wraps onto low addresses, so claim both segments; a range
    # covering the whole address space claims all of it.
    limit = 1 << 64
    end = pointer + size
    if size >= limit:
        segments = [(0, limit)]
    elif end > limit:
        segments = [(pointer, limit), (0, end - limit)]
    else:
        segments = [(pointer, end)]
    for seg_start, seg_end in segments:
        for start, claimed_end in freed:
            if seg_start < claimed_end and start < seg_end:
                raise ValueError(
                    "%s delete range [%#x, %#x) overlaps claimed "
                    "[%#x, %#x)" % (name, seg_start, seg_end, start,
                                    claimed_end))
    freed.extend(segments)


def _read_string(name, string, freed):
    """Snapshot one string member; return its delete op or None.

    The shape is read exactly: a plain String whose is_heap flag is a
    plain bool. A heap string's pointer and capacity are both
    read at qword width. A short string's pointer and capacity are never
    read by the routine, so they stay unread here too.
    """
    if type(string) is not String:
        raise ValueError("%s is not a String: %r" % (name, string))
    is_heap = _field(string, "is_heap")
    if type(is_heap) is not bool:
        raise ValueError("%s.is_heap is not a bool: %r" % (name, is_heap))
    if not is_heap:
        return None
    pointer = _qword(name + ".pointer", _field(string, "pointer"))
    size = (_qword(name + ".capacity",
                   _field(string, "capacity")) + 1) & MASK64
    _claim_delete(freed, name, pointer, size)
    return ("delete", pointer, size)


def _read_chain(name, node, seen, freed, ops):
    """Snapshot one chain exactly, appending its ops in native order.

    Every node must be a plain Node whose pointer token is read at
    qword width,
    visited exactly once across both chains (no sharing, no cycles);
    field_18 is passed to the callee as-is, pinned by call shape only.
    """
    while node is not None:
        if type(node) is not Node:
            raise ValueError("%s node is not a Node: %r" % (name, node))
        if id(node) in seen:
            raise ValueError("%s chain revisits a node: %r" % (name, node))
        seen.add(id(node))
        pointer = _qword(name + " node pointer",
                         _field(node, "pointer"))
        field_18 = _field(node, "field_18")
        str_40 = _read_string(name + ".str_40",
                              _field(node, "str_40"), freed)
        str_20 = _read_string(name + ".str_20",
                              _field(node, "str_20"), freed)
        _claim_delete(freed, name + " node", pointer, 0x60)
        nxt = _field(node, "next")
        ops.append(("call", field_18))
        if str_40 is not None:
            ops.append(str_40)
        if str_20 is not None:
            ops.append(str_20)
        ops.append(("delete", pointer, 0x60))
        node = nxt


_STRING_KEYS = ("str_228", "str_208", "str_1e8", "str_1c8", "str_1a8",
                "str_188", "str_168", "str_148", "str_128", "str_108",
                "str_e8", "str_c8")
_CHAIN_KEYS = ("chain_288", "chain_258")


def object_teardown(obj):
    """Run the phases of 0x5d50170 over obj; return the op list.

    The object must be a plain dict carrying every member the routine
    reads under a plain-str key; extra members are never read and stay
    unread. The whole shape is validated while the op list is built,
    so a malformed member is refused with ValueError and no partial
    op list escapes.
    """
    if type(obj) is not dict:
        raise ValueError("obj is not a plain dict: %r" % (obj,))
    required = _CHAIN_KEYS + _STRING_KEYS
    for key in obj:
        if key in required and type(key) is not str:
            raise ValueError("obj key is not a plain str: %r" % (key,))
    members = {}
    for key in required:
        if key not in obj:
            raise ValueError("obj is missing %r" % (key,))
        members[key] = obj[key]
    ops = []
    seen = set()
    freed = []
    for key in _CHAIN_KEYS:
        _read_chain(key, members[key], seen, freed, ops)
    for key in _STRING_KEYS:
        op = _read_string(key, members[key], freed)
        if op is not None:
            ops.append(op)
    return ops


def empty_obj():
    """An object with every member short-form, null or empty."""
    short = lambda: String(None, 0, False)
    return {
        "chain_288": None,
        "chain_258": None,
        "str_228": short(),
        "str_208": short(),
        "str_1e8": short(),
        "str_1c8": short(),
        "str_1a8": short(),
        "str_188": short(),
        "str_168": short(),
        "str_148": short(),
        "str_128": short(),
        "str_108": short(),
        "str_e8": short(),
        "str_c8": short(),
    }
