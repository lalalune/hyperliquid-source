"""Python model of node #115 routine 0x5d52380 (RE-001).

Faithful step-for-step model of the routine's observable behaviour:
the circular-list min/max scan, the (min, max) emit, the record
zeroing, the computed-but-unconsumed quotient, the chain walk, and
the tail build choice. Lock/unlock, emit, builders and assign are
call-shape only in the binary, so the model reports them as events
rather than executing their internals.
"""
import numbers

MAGIC = 0x28F5C28F5C28F5C3
MASK64 = (1 << 64) - 1

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _exact_dict(value, name):
    # Exact dict only: a dict subclass can spell a node's fields
    # through __getitem__, and a non-mapping faults raw.
    if type(value) is not dict:
        raise ValueError("%s must be a dict" % name)
    return value


def _token(value, name="node id"):
    # Node ids are opaque tokens: an exact integer reads at qword
    # width, an exact str/bytes token compares by value, and any
    # other token compares by identity only. A bool/float or
    # int-subclass spelling hashes and compares equal to the
    # integer id it aliases (True and 1.0 both find node 1), and
    # a str subclass can spell return-to-root through __eq__, so
    # those spellings never name a node.
    if isinstance(value, numbers.Number) and type(value) is not int:
        # Bool/float/int-subclass already refused here; complex,
        # Decimal and Fraction spellings hash/compare equal to the
        # integer id they alias yet passed as opaque node ids.
        raise ValueError("%s is not a node id: %r" % (name, value))
    if type(value) is int:
        return value & MASK64
    return value


def _canon(token):
    token = _token(token)
    if type(token) is int:
        return ("int", token)
    if type(token) is str:
        return ("str", token)
    if type(token) is bytes:
        return ("bytes", token)
    return ("id", id(token))


def _token_eq(a, b):
    return _canon(a) == _canon(b)


_MISSING = object()


def _node(nodes, node_id):
    # Resolve only the reached id: exact int/str/bytes keys match
    # by value at qword width, opaque keys by identity, and two
    # spellings of the reached id collide. A missing node is a
    # refused model input, not a raw KeyError, and an unhashable
    # or aliasing id never reaches the map read.
    token = _token(node_id)
    # A dedicated sentinel, not None: a None-valued entry under
    # one qword spelling (1) must not mask a second spelling
    # (1 + 2**64) of the same id, or whether the collision
    # refuses depends on dict insertion order and the scan
    # silently reads the second spelling's node.
    found = _MISSING
    for key, value in nodes.items():
        if _canon(key) == _canon(token):
            if found is not _MISSING:
                raise ValueError("node ids collide at %r" % (token,))
            found = value
    if found is _MISSING:
        raise ValueError("missing node %r" % (token,))
    return _exact_dict(found, "node")


def _field(node, name):
    # A str-subclass key hash/eq-matches the documented field
    # name, so membership plus subscript would read next/flag/
    # a/b/kind/nxt/down from a key that is not the field name.
    # Only an exact str key spells the field; a missing or
    # respelled one keeps the missing-field ValueError, and
    # fields on unread arms stay unread.
    if not any(type(key) is str and key == name for key in node):
        raise ValueError("node is missing field %r" % name)
    return node[name]


class OutOfRange(Exception):
    """The routine's out_of_range throw."""


def scan_list(nodes, root):
    """Circular-list scan.

    nodes: id -> {"next": id, "a": int, "b": int, "flag": int}.
    root: the sentinel id; nodes[root]["next"] is the first node.
    Return (mn, mx) over the nonzero maxima of unflagged nodes.
    Return None for the empty path, including an all-ones minimum.
    """
    # MASK64 is the qword width: rebound, the scan
    # bounded at a foreign width.
    if globals().get("MASK64") != (1 << 64) - 1:
        raise ValueError("MASK64 constant is not pinned")
    _exact_dict(nodes, "nodes")
    root = _token(root, "root")
    start = _field(_node(nodes, root), "next")
    if _token_eq(start, root):
        return None
    mn = MASK64
    mx = 0
    cur = start
    seen = set()
    while True:
        # A chain that cycles without returning to the root never
        # terminates natively; refuse it instead of looping.
        canon = _canon(cur)
        if canon in seen:
            raise ValueError("scan chain does not return to the root")
        seen.add(canon)
        node = _node(nodes, cur)
        # Flag is the single byte at +0x3d; the pair at
        # +0x658/+0x660 are qwords (unsigned maximum:
        # 0x5d523f7 cmp %rcx,%rdx; 0x5d523fa cmovb %rcx,%rdx).
        if _exact(_field(node, "flag"), "flag") & 0xFF == 0:
            a = _exact(_field(node, "a"), "a") & MASK64
            b = _exact(_field(node, "b"), "b") & MASK64
            v = a if a > b else b
            if v != 0:
                mn = min(mn, v)
                mx = max(mx, v)
        cur = _field(node, "next")
        if _token_eq(cur, root):
            break
    # 0x5d5241d tests the final minimum. An all-ones node can
    # still contribute to mx when another node lowers mn.
    if mn == MASK64:
        return None
    return (mn, mx)


def quotient(min_value):
    """The routine's multiply-shift quotient from mn.

    rbx = mn + 99 (mod 2^64); rdx = rbx >> 2; rdx:rax = MAGIC * rdx;
    result = (rdx:rax >> 64) >> 2. Ordinary values give
    floor((mn + 99) / 100); the wrap corner gives 0.
    """
    # MAGIC/MASK64 are pinned: rebound, the quotient
    # divided by a foreign constant.
    if globals().get("MAGIC") != 0x28F5C28F5C28F5C3 or \
            globals().get("MASK64") != (1 << 64) - 1:
        raise ValueError("minmax constants are not pinned")
    rbx = ((_exact(min_value, "min value") & MASK64) + 0x63) & MASK64
    rdx = rbx >> 2
    return ((MAGIC * rdx) >> 64) >> 2


def _is_null(pointer):
    # The walk tests its three pointers as qwords (0x5d52498 test
    # %rcx,%rcx; 0x5d524b6 test %rax,%rax; 0x5d524d0 test
    # %rsi,%rsi), so an integer id that is zero at qword width is
    # the same null as None. Bool/float zeros stay refused by _token.
    return pointer is None or (
        type(pointer) is int and pointer & MASK64 == 0)


def _check(node, nodes, sentinel):
    if _token_eq(node, sentinel):
        raise OutOfRange("walk backed up to the sentinel")
    if _exact(_field(_node(nodes, node), "kind"), "kind") & 0xFF > 3:
        raise OutOfRange("end node kind above 3")
    return ("found", node)


def walk_chain(nodes, head, sentinel):
    """The routine's chain walk, step for step.

    nodes: id -> {"kind": int, "nxt": id | None, "down": id | None}.
    head: the [H+0x1790] node id, or None for a null head.
    An integer 0 (at qword width) is the null pointer as well.
    sentinel: the H+0x1788 id (never a node).
    Returns ("found", node_id); raises OutOfRange on the throw paths.
    """
    if _is_null(head):
        raise OutOfRange("null walk head")
    _exact_dict(nodes, "nodes")
    rcx = _token(head, "head")
    rdx = _token(sentinel, "sentinel")
    seen = set()
    while True:
        # Outer loop head (0x5d524a8). A repeated (node, backup)
        # state cycles forever natively; refuse it instead.
        state = (_canon(rcx), _canon(rdx))
        if state in seen:
            raise ValueError("walk chain does not terminate")
        seen.add(state)
        walk_node = _node(nodes, rcx)
        kind = _exact(_field(walk_node, "kind"), "kind") & 0xFF
        rsi = _field(walk_node, "nxt")
        rax = _field(walk_node, "down")
        if kind > 2:
            # Step via +0x10 (0x5d524d0).
            if _is_null(rsi):
                return _check(rcx, nodes, sentinel)
            rdx = rcx
            rcx = _token(rsi, "nxt")
            continue
        if _is_null(rax):
            return _check(rdx, nodes, sentinel)
        rcx = _token(rax, "down")
        # Inner loop (0x5d524b6).
        while True:
            state = (_canon(rcx), _canon(rdx))
            if state in seen:
                raise ValueError("walk chain does not terminate")
            seen.add(state)
            walk_node = _node(nodes, rcx)
            kind = _exact(_field(walk_node, "kind"), "kind") & 0xFF
            rsi = _field(walk_node, "nxt")
            rax = _field(walk_node, "down")
            if kind <= 2:
                if _is_null(rax):
                    return _check(rdx, nodes, sentinel)
                rcx = _token(rax, "down")
                continue
            # Kind > 2: step via +0x10 (0x5d524d0).
            if _is_null(rsi):
                return _check(rcx, nodes, sentinel)
            rdx = rcx
            rcx = _token(rsi, "nxt")
            break


def run(scan_nodes, scan_root, walk_nodes, walk_head, sentinel):
    """Run the whole routine over abstract holders.

    Returns a dict with the emit pair, the zeroed record fields, the
    quotient (None on the empty path), the walk outcome, and which
    temp builder the tail uses.
    """
    scanned = scan_list(scan_nodes, scan_root)
    out = {"dword0": 0, "word4": 0, "qword8": 0}
    if scanned is None:
        return {"emit": (0, 0), "out": out, "quotient": None,
                "walk": "skipped", "temp_builder": "default"}
    mn, mx = scanned
    q = quotient(mn)
    rbx = (mn + 0x63) & MASK64
    if rbx <= 0x63:
        return {"emit": (mn, mx), "out": out, "quotient": q,
                "walk": "skipped-wrap", "temp_builder": "default"}
    found = walk_chain(walk_nodes, walk_head, sentinel)
    return {"emit": (mn, mx), "out": out, "quotient": q,
            "walk": found, "temp_builder": "found"}
