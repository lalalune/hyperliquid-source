"""Python model of node #115 routine 0x5d520d0 (RE-001 map-at lookup).

The routine takes an out record and a holder and returns the out
record. The model takes the holder flags and head node directly, plus
the builder, assign and delete callables, because the binary's
builders (0x5f22020, 0x5f22f80) and assign helper (0x5d49b10) are
pinned by call shape only.

Graph nodes carry kind (a byte at +0x20, compared with ``cmpb``),
next (+0x10), alt (+0x18) and field (+0x28) attributes. The holder
flags are dwords (loaded and tested as ``%r8d``), the builder temp
flag is one byte (``cmpb $0,(%rsp)``), and the phase-2 copy moves a
dword and a word; the model reads each of those at native width.
The sentinel is a dedicated node object; a walk that ends
with the sentinel as its candidate raises, exactly as the binary's
sentinel comparison does. A phase 1 or phase 2 walk that steps onto
the sentinel itself stops there in the model; the binary instead reads
the sentinel's kind byte at that point, which is not pinned, so that
corner is an assumption, not established semantics. The walks carry no
visited set, so a cyclic graph loops forever in the binary as in the
model.
"""


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


class OutOfRangeError(Exception):
    """Stands for the std::out_of_range throw with literal "map::at"."""


class Node:
    def __init__(self, kind, nxt=None, alt=None, field=0):
        self.kind = kind
        self.next = nxt
        self.alt = alt
        self.field = field


SENTINEL = Node(kind=None)


def _kind(node):
    """The node kind byte at +0x20."""
    return _exact(node.kind, "kind") & 0xFF


def _exact_node(value, name):
    """A graph link is None (null) or an exact Node, nothing else.

    A dict/string/0 head or link is not a node the walks can read:
    duck-typing it crashed with AttributeError mid-walk (or, for a
    foreign object with next/alt/kind attributes, silently walked a
    graph that is not the documented one).
    """
    if value is not None and type(value) is not Node:
        raise ValueError("%s must be an exact Node or None" % name)
    return value


def _link(node, attr):
    return _exact_node(getattr(node, attr), attr + " link")


def _field(node):
    """The candidate field at +0x28, read as a qword before building."""
    return _exact(node.field, "field") & 0xFFFFFFFFFFFFFFFF


def _callable(value, name):
    if not callable(value):
        raise ValueError("%s must be callable" % name)
    return value


class Temp:
    """Builder temp record: flag byte, dword, word, qword."""

    def __init__(self, flag, dword=0, word=0, qword=None):
        self.flag = flag
        self.dword = dword
        self.word = word
        self.qword = qword


class Out:
    """Out record. gap stays None: bytes +0x06..+0x07 are never written."""

    def __init__(self):
        self.dword = None
        self.word = None
        self.qword = None
        self.gap = None


def _exact_temp(value):
    """The builder returns a Temp record, not a duck-typed stand-in."""
    if type(value) is not Temp:
        raise ValueError("builder must return an exact Temp")
    return value


def _delete_pointer(temp):
    """The temp qword as a delete[] pointer, or None when null.

    The qword is a native 64-bit pointer field on every path that
    deletes it, not only on the phase-2 copy: a bool/float/string
    spelling must not reach delete, and a wide-zero or plain 0
    spelling is the null pointer the binary tests before deleting.
    """
    if temp.qword is None:
        return None
    pointer = _exact(temp.qword, "temp qword") & 0xFFFFFFFFFFFFFFFF
    return pointer if pointer else None


def _delete_temp(temp, delete, events):
    pointer = _delete_pointer(temp)
    if pointer is not None:
        _callable(delete, "delete")(pointer)
        events.append(("delete", pointer))


def _zero_path(out, temp, assign, delete, events):
    # Validate the assign/delete callees and the delete pointer
    # before mutating out or running either callee, so a refused
    # spelling leaves the out record and the temp untouched. The
    # delete callee stays unread when the temp qword is null.
    pointer = _delete_pointer(temp)
    _callable(assign, "assign")
    if pointer is not None:
        _callable(delete, "delete")
    out.dword = 0
    out.word = 0
    out.qword = 0
    assign(out, temp)
    events.append(("assign",))
    if pointer is not None:
        delete(pointer)
        events.append(("delete", pointer))


def map_at_lookup(flag0, flag1, head, builder, assign, delete):
    """Run the lookup. Returns (out, events).

    flag0: dword at H+0x5d0; flag1: dword at H+0x5d4.
    head: first graph node, or None for a null head pointer.
    builder(tag, field): stands for 0x5f22020 (tags 0, 1) and
        0x5f22f80 (tag 2); returns a Temp.
    assign(out, temp): stands for 0x5d49b10.
    delete(pointer): stands for the delete[] call on a temp qword.
    events: ("build", tag, field), ("assign",) and ("delete", pointer)
        in binary order.
    """
    events = []
    out = Out()
    head_now = head
    # Phase A: +0x10 chain to the last non-null node, kind must be 0.
    if _exact(flag0, "flag0") & 0xFFFFFFFF != 0:
        if head_now is None:
            raise OutOfRangeError("map::at")
        cur = _exact_node(head_now, "head")
        while True:
            last = cur
            cur = _link(cur, "next")
            if cur is None:
                break
        if last is SENTINEL:
            raise OutOfRangeError("map::at")
        if _kind(last) != 0:
            raise OutOfRangeError("map::at")
        field = _field(last)
        temp = _exact_temp(_callable(builder, "builder")(0, field))
        events.append(("build", 0, field))
        if _exact(temp.flag, "temp flag") & 0xFF != 0:
            _zero_path(out, temp, assign, delete, events)
            return out, events
        _delete_temp(temp, delete, events)
        head_now = head
    # Phase 1: kind-0 nodes step via alt, kind-nonzero nodes are
    # candidates descending via next; candidate kind must be <= 1.
    if _exact(flag1, "flag1") & 0xFFFFFFFF != 0:
        if head_now is None:
            raise OutOfRangeError("map::at")
        cand = SENTINEL
        cur = _exact_node(head_now, "head")
        while True:
            if cur is SENTINEL:
                break
            if _kind(cur) == 0:
                nxt = _link(cur, "alt")
                if nxt is None:
                    break
                cur = nxt
            else:
                cand = cur
                nxt = _link(cur, "next")
                if nxt is None:
                    break
                cur = nxt
        if cand is SENTINEL:
            raise OutOfRangeError("map::at")
        if _kind(cand) > 1:
            raise OutOfRangeError("map::at")
        field = _field(cand)
        temp = _exact_temp(_callable(builder, "builder")(1, field))
        events.append(("build", 1, field))
        if _exact(temp.flag, "temp flag") & 0xFF != 0:
            _zero_path(out, temp, assign, delete, events)
            return out, events
        _delete_temp(temp, delete, events)
        head_now = head
    # Phase 2: kind-at-most-1 nodes step via alt, kind-above-1 nodes
    # are candidates descending via next; candidate kind must be <= 2.
    if head_now is None:
        raise OutOfRangeError("map::at")
    cand = SENTINEL
    cur = _exact_node(head_now, "head")
    while True:
        if cur is SENTINEL:
            break
        if _kind(cur) <= 1:
            nxt = _link(cur, "alt")
            if nxt is None:
                break
            cur = nxt
        else:
            cand = cur
            nxt = _link(cur, "next")
            if nxt is None:
                break
            cur = nxt
    if cand is SENTINEL:
        raise OutOfRangeError("map::at")
    if _kind(cand) > 2:
        raise OutOfRangeError("map::at")
    field = _field(cand)
    temp = _exact_temp(_callable(builder, "builder")(2, field))
    events.append(("build", 2, field))
    dword = _exact(temp.dword, "temp dword") & 0xFFFFFFFF
    word = _exact(temp.word, "temp word") & 65535
    # The copied qword is a native 64-bit field too: a bool/float
    # spelling must not alias 1 (None stays the null pointer).
    qword = None if temp.qword is None else \
        _exact(temp.qword, "temp qword") & 0xFFFFFFFFFFFFFFFF
    out.dword = dword
    out.word = word
    out.qword = qword
    return out, events
