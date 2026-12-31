"""Python model of the RE-001 deep tree teardown routine 0x5d55d50 (node #115).

Models only the established semantics from
research/work-items/RE-001-deep-tree-teardown-55d50-115/:
a 0x50-byte node whose +0x18 field is the first child, whose +0x10 field
is the next sibling, whose +0x48 field is a refcounted pointer released
through the shared helper 0x5d350c0, and whose +0x20 field is a
libstdc++ string whose heap buffer (when not stored inline) is freed
with size capacity + 1. The binary unrolls the first eight descent
levels and then calls itself for deeper levels; that unrolling is an
implementation detail and is not modelled, because the observable
disposal order is the same recursive post-order at every depth.
"""
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



NODE_SIZE = 0x50
MASK64 = (1 << 64) - 1


def _null_to_none(value):
    """Treat a zero 64-bit pointer qword (exact int, bool refused) as null.
    0x5d55d50 tests root, down (+0x18), next (+0x10), and ref (+0x48)
    with 64-bit test instructions (0x5d55d63, 0x5d560cb, 0x5d56105)."""
    if value is None or (type(value) is int and (value & MASK64) == 0):
        return None
    return value


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


class Ref:
    """A refcounted pointer target; owners counts owning references."""

    def __init__(self, name, owners=0):
        self.name = name
        self.owners = owners
        self.destroyed = False

    def __repr__(self):
        return f"Ref({self.name!r}, owners={self.owners})"


def _field(obj, name):
    # A deleted modelled field crashed raw with AttributeError
    # (for Ref.name, after owners had already been decremented)
    # instead of refusing before any state moves.
    # Only an exact str key in the instance dict is the stored
    # field: getattr also found a str-subclass key hash-equal to
    # name/down/next/ref/disposed/owners, so the teardown ran on
    # a field nobody stored under that name.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r"
                     % (type(obj).__name__, name))


def _check_ref(ref):
    # The payload is the modelled Ref: a fake object spelling
    # owners/destroyed/name fed its own values into the release,
    # and destroyed read by truthiness (0 spelled a live ref).
    if type(ref) is not Ref:
        raise ValueError("ref must be an exact Ref")
    # name is read by the release events, so its presence is
    # required here, before owners moves.
    _field(ref, "name")
    if type(_field(ref, "destroyed")) is not bool:
        raise ValueError("destroyed must be an exact bool")
    if type(_field(ref, "owners")) is not int or ref.owners < 1 \
            or ref.destroyed:
        raise ValueError(f"ref {ref.name!r} has no live owner to release")


def _check_events(events):
    # The event sink is a list (a subclass stays readable, as
    # the pinned load-order trace reads through one): anything
    # else crashed raw on append, after owners had moved.
    if not isinstance(events, list):
        raise ValueError("events must be a list")


def release(ref, events):
    """Shared release helper 0x5d350c0, simplified: decrement, destroy at zero."""
    ref = _null_to_none(ref)
    if ref is None:
        return
    _check_ref(ref)
    _check_events(events)
    ref.owners -= 1
    events.append(("release", ref.name))
    if ref.owners == 0:
        ref.destroyed = True
        events.append(("destroy", ref.name))


class Node:
    """One 0x50-byte tree node.

    down: first child (+0x18); next: next sibling (+0x10);
    ref: refcounted pointer at +0x48 (or None); heap_string: True when
    the +0x20 string's buffer is heap-allocated rather than inline;
    capacity: the string's allocated capacity when heap_string is True.
    """

    def __init__(self, name, down=None, next=None, ref=None,
                 heap_string=False, capacity=0):
        self.name = name
        self.down = down
        self.next = next
        self.ref = ref
        self.heap_string = heap_string
        self.capacity = capacity
        self.disposed = False


def _check_node(node):
    # The node is the modelled Node: a fake object spelling the
    # slots walked the teardown as a node, and disposed read by
    # truthiness (0 spelled a live node, "false" a disposed one).
    if type(node) is not Node:
        raise ValueError("node must be an exact Node")
    # Every field the walk/disposal reads must be present;
    # capacity stays unread on the inline-string arm.
    for field in ("name", "down", "next", "ref"):
        _field(node, field)
    if type(_field(node, "disposed")) is not bool:
        raise ValueError("disposed must be an exact bool")
    if node.disposed:
        raise ValueError(f"node {node.name!r} is already disposed")
    if type(_field(node, "heap_string")) is not bool:
        raise ValueError("heap_string must be a bool")
    if node.heap_string:
        _qword("capacity", _field(node, "capacity"))
    ref = _null_to_none(node.ref)
    if ref is not None:
        _check_ref(ref)


def _validate_tree(node):
    """Reject malformed trees before any disposal mutates state.

    The binary walks raw links with no visited set, so the model only
    accepts the tree shape its docstring describes: each node reached
    exactly once (no sharing, no cycles), no node already disposed,
    and every ref carrying at least as many live owners as the number
    of nodes that will release it.
    """
    seen = set()
    ref_releases = {}
    pending = [node]
    while pending:
        node = pending.pop()
        if id(node) in seen:
            raise ValueError(f"node {node.name!r} is reached more than once")
        seen.add(id(node))
        _check_node(node)
        ref = _null_to_none(node.ref)
        if ref is not None:
            ref_releases[id(ref)] = _get_strict(ref_releases, id(ref), 0) + 1
            if ref_releases[id(ref)] > ref.owners:
                raise ValueError(
                    f"ref {ref.name!r} released more times than it has owners")
        nxt = _null_to_none(node.next)
        if nxt is not None:
            pending.append(nxt)
        down = _null_to_none(node.down)
        if down is not None:
            pending.append(down)


def dispose_node(node, events):
    """Dispose one node: release +0x48, free a heap string buffer, delete node."""
    _check_node(node)
    _check_events(events)
    release(node.ref, events)
    if node.heap_string:
        events.append(("delete_string", (_qword("capacity", node.capacity) + 1) & MASK64))
    events.append(("delete_node", node.name, NODE_SIZE))
    node.disposed = True


def teardown(node, events):
    """Routine 0x5d55d50: post-order teardown of a node tree.

    Children before the node, siblings in chain order, the node's own
    next sibling after the node. A null root is a no-op.
    """
    node = _null_to_none(node)
    if node is None:
        return
    _check_events(events)
    _validate_tree(node)

    parents = []
    while node is not None or parents:
        while node is not None:
            parents.append(node)
            node = _null_to_none(node.down)
        current = parents.pop()
        # The root saves +0x10 in RBX at 0x5d560c7, before releasing
        # +0x48. Even the deepest unrolled level saves it at 0x5d55df5.
        node = _null_to_none(current.next)
        dispose_node(current, events)
