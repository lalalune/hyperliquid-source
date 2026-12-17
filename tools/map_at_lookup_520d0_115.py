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


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # Pointer slots are qwords: a plain integer 0 (or 2**64
    # wrapping to it) is the null the walks terminate on and
    # delete[] skips, exactly like None. Opaque/nonzero values
    # stay live.
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _delete_temp(temp, delete, events):
    if not _is_null_qword(temp.qword):
        delete(temp.qword)
        events.append(("delete", temp.qword))


def _zero_path(out, temp, assign, delete, events):
    out.dword = 0
    out.word = 0
    out.qword = 0
    assign(out, temp)
    events.append(("assign",))
    _delete_temp(temp, delete, events)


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
        if _is_null_qword(head_now):
            raise OutOfRangeError("map::at")
        cur = head_now
        while True:
            last = cur
            cur = cur.next
            if _is_null_qword(cur):
                break
        if last is SENTINEL:
            raise OutOfRangeError("map::at")
        if _kind(last) != 0:
            raise OutOfRangeError("map::at")
        temp = builder(0, last.field)
        events.append(("build", 0, last.field))
        if _exact(temp.flag, "temp flag") & 0xFF != 0:
            _zero_path(out, temp, assign, delete, events)
            return out, events
        _delete_temp(temp, delete, events)
        head_now = head
    # Phase 1: kind-0 nodes step via alt, kind-nonzero nodes are
    # candidates descending via next; candidate kind must be <= 1.
    if _exact(flag1, "flag1") & 0xFFFFFFFF != 0:
        if _is_null_qword(head_now):
            raise OutOfRangeError("map::at")
        cand = SENTINEL
        cur = head_now
        while True:
            if cur is SENTINEL:
                break
            if _kind(cur) == 0:
                nxt = cur.alt
                if _is_null_qword(nxt):
                    break
                cur = nxt
            else:
                cand = cur
                nxt = cur.next
                if _is_null_qword(nxt):
                    break
                cur = nxt
        if cand is SENTINEL:
            raise OutOfRangeError("map::at")
        if _kind(cand) > 1:
            raise OutOfRangeError("map::at")
        temp = builder(1, cand.field)
        events.append(("build", 1, cand.field))
        if _exact(temp.flag, "temp flag") & 0xFF != 0:
            _zero_path(out, temp, assign, delete, events)
            return out, events
        _delete_temp(temp, delete, events)
        head_now = head
    # Phase 2: kind-at-most-1 nodes step via alt, kind-above-1 nodes
    # are candidates descending via next; candidate kind must be <= 2.
    if _is_null_qword(head_now):
        raise OutOfRangeError("map::at")
    cand = SENTINEL
    cur = head_now
    while True:
        if cur is SENTINEL:
            break
        if _kind(cur) <= 1:
            nxt = cur.alt
            if _is_null_qword(nxt):
                break
            cur = nxt
        else:
            cand = cur
            nxt = cur.next
            if _is_null_qword(nxt):
                break
            cur = nxt
    if cand is SENTINEL:
        raise OutOfRangeError("map::at")
    if _kind(cand) > 2:
        raise OutOfRangeError("map::at")
    temp = builder(2, cand.field)
    events.append(("build", 2, cand.field))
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
