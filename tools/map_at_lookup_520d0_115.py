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


def _node(value):
    # Graph nodes are the modelled Node records: a duck-typed or
    # subclass object can spell kind/next/alt/field through its
    # own attributes, and a foreign link crashes the walks with
    # a raw AttributeError mid-walk.
    if type(value) is not Node:
        raise ValueError("graph node is not an exact Node")
    return value


def _attr(record, name, owner):
    # A modelled record whose slot was deleted after
    # construction crashes the walks and temp reads with a raw
    # AttributeError mid-walk; refuse it like the foreign
    # spellings above. Only an exact str key in the instance
    # dict is the stored slot: getattr also found a str-subclass
    # key hash-equal to kind/next/alt/field/flag/dword/word/
    # qword (and any class attribute), so the kind byte, chain
    # links, candidate field and temp copy were read from a
    # spelling nobody stored on the record.
    try:
        state = object.__getattribute__(record, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing slot %r" % (owner, name))


def _kind(node):
    """The node kind byte at +0x20."""
    return _exact(_attr(_node(node), "kind", "graph node"),
                  "kind") & 0xFF


def _field(node):
    # The candidate field at +0x28 is a qword read once before
    # the builder runs: capture the masked value so the build
    # event records the field that was built, even if the
    # builder rewrites the node.
    return _exact(_attr(_node(node), "field", "graph node"),
                  "field") & MASK64


def _temp(value):
    # Builder results are the modelled Temp records: a foreign
    # result crashes the flag/copy reads with a raw
    # AttributeError, and a subclass can spell the flag byte.
    if type(value) is not Temp:
        raise ValueError("builder result is not an exact Temp")
    return value


def _callable(value, name):
    if not callable(value):
        raise ValueError("%s is not callable" % name)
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


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # Pointer slots are qwords: a plain integer 0 (or 2**64
    # wrapping to it) is the null the walks terminate on and
    # delete[] skips, exactly like None. Opaque/nonzero values
    # stay live.
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _checked_qword(temp):
    # The temp qword is a pointer slot: capture it once, refuse
    # a bool/float spelling instead of deleting it as pointer 1,
    # and mask a wide spelling to its low 64 bits. A null
    # spelling (None, 0, 2**64) returns None.
    qword = _attr(temp, "qword", "builder temp")
    if _is_null_qword(qword):
        return None
    return _exact(qword, "temp qword") & MASK64


def _delete_temp(temp, delete, events):
    qword = _checked_qword(temp)
    if qword is not None:
        _callable(delete, "delete")
        delete(qword)
        events.append(("delete", qword))


def _zero_path(out, temp, assign, delete, events):
    # Validate both callees and the delete pointer before the
    # assign call, so a refused spelling cannot half-consume
    # the temp: neither callee runs on a refused zero path.
    qword = _checked_qword(temp)
    _callable(assign, "assign")
    if qword is not None:
        _callable(delete, "delete")
    out.dword = 0
    out.word = 0
    out.qword = 0
    assign(out, temp)
    events.append(("assign",))
    if qword is not None:
        delete(qword)
        events.append(("delete", qword))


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
    _seen_temps = set()
    # Phase A: +0x10 chain to the last non-null node, kind must be 0.
    if _exact(flag0, "flag0") & 0xFFFFFFFF != 0:
        if _is_null_qword(head_now):
            raise OutOfRangeError("map::at")
        cur = _node(head_now)
        while True:
            last = cur
            nxt = _attr(cur, "next", "graph node")
            if _is_null_qword(nxt):
                break
            cur = _node(nxt)
        if last is SENTINEL:
            raise OutOfRangeError("map::at")
        if _kind(last) != 0:
            raise OutOfRangeError("map::at")
        field = _field(last)
        _callable(builder, "builder")
        temp = _temp(builder(0, field))
        # Each phase builds a fresh temp on the stack: the
        # same Temp object handed back by a later phase is
        # the record whose qword an earlier phase already
        # deleted (or assigned), read again as live.
        if id(temp) in _seen_temps:
            raise ValueError("builder temp is reused across phases")
        _seen_temps.add(id(temp))
        events.append(("build", 0, field))
        if _exact(_attr(temp, "flag", "builder temp"), "temp flag") & 0xFF != 0:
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
        cur = _node(head_now)
        while True:
            if cur is SENTINEL:
                break
            if _kind(cur) == 0:
                nxt = _attr(cur, "alt", "graph node")
                if _is_null_qword(nxt):
                    break
                cur = _node(nxt)
            else:
                cand = cur
                nxt = _attr(cur, "next", "graph node")
                if _is_null_qword(nxt):
                    break
                cur = _node(nxt)
        if cand is SENTINEL:
            raise OutOfRangeError("map::at")
        if _kind(cand) > 1:
            raise OutOfRangeError("map::at")
        field = _field(cand)
        _callable(builder, "builder")
        temp = _temp(builder(1, field))
        if id(temp) in _seen_temps:
            raise ValueError("builder temp is reused across phases")
        _seen_temps.add(id(temp))
        events.append(("build", 1, field))
        if _exact(_attr(temp, "flag", "builder temp"), "temp flag") & 0xFF != 0:
            _zero_path(out, temp, assign, delete, events)
            return out, events
        _delete_temp(temp, delete, events)
        head_now = head
    # Phase 2: kind-at-most-1 nodes step via alt, kind-above-1 nodes
    # are candidates descending via next; candidate kind must be <= 2.
    if _is_null_qword(head_now):
        raise OutOfRangeError("map::at")
    cand = SENTINEL
    cur = _node(head_now)
    while True:
        if cur is SENTINEL:
            break
        if _kind(cur) <= 1:
            nxt = _attr(cur, "alt", "graph node")
            if _is_null_qword(nxt):
                break
            cur = _node(nxt)
        else:
            cand = cur
            nxt = _attr(cur, "next", "graph node")
            if _is_null_qword(nxt):
                break
            cur = _node(nxt)
    if cand is SENTINEL:
        raise OutOfRangeError("map::at")
    if _kind(cand) > 2:
        raise OutOfRangeError("map::at")
    field = _field(cand)
    _callable(builder, "builder")
    temp = _temp(builder(2, field))
    if id(temp) in _seen_temps:
        raise ValueError("builder temp is reused across phases")
    _seen_temps.add(id(temp))
    events.append(("build", 2, field))
    dword = _exact(_attr(temp, "dword", "builder temp"), "temp dword") & 0xFFFFFFFF
    word = _exact(_attr(temp, "word", "builder temp"), "temp word") & 65535
    # The copied qword is a native 64-bit field too: a bool/float
    # spelling must not alias 1 (None stays the null pointer).
    temp_qword = _attr(temp, "qword", "builder temp")
    qword = None if temp_qword is None else \
        _exact(temp_qword, "temp qword") & 0xFFFFFFFFFFFFFFFF
    out.dword = dword
    out.word = word
    out.qword = qword
    return out, events
