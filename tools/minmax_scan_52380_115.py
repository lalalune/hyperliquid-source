"""Python model of node #115 routine 0x5d52380 (RE-001).

Faithful step-for-step model of the routine's observable behaviour:
the circular-list min/max scan, the (min, max) emit, the record
zeroing, the computed-but-unconsumed quotient, the chain walk, and
the tail build choice. Lock/unlock, emit, builders and assign are
call-shape only in the binary, so the model reports them as events
rather than executing their internals.
"""
MAGIC = 0x28F5C28F5C28F5C3
MASK64 = (1 << 64) - 1

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _id(value, name):
    # Node ids are opaque tokens, but a bool/float/int-subclass
    # spelling hashes and compares equal to a plain int id (True
    # and 1.0 both alias node 1), so it would name a node the
    # pointer never named instead of a distinct missing one.
    if isinstance(value, bool) or isinstance(value, float) or (
            isinstance(value, int) and type(value) is not int):
        raise ValueError("%s is not a node id: %r" % (name, value))
    return value


def _nodes(value, name="nodes"):
    # The documented shape is a plain dict mapping ids to records;
    # a dict subclass could fabricate records on lookup, and its
    # stored keys must not alias a plain int id either.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    for key in value:
        _id(key, name + " key")
    return value


def _record(nodes, node_id, name="node"):
    try:
        record = nodes[node_id]
    except KeyError:
        raise ValueError("%s %r is missing" % (name, node_id)) from None
    if type(record) is not dict:
        raise ValueError("%s record must be an exact dict" % name)
    return record


def _field(record, key, name):
    try:
        return record[key]
    except KeyError:
        raise ValueError("%s record has no %r field" % (name, key)) from None


class OutOfRange(Exception):
    """The routine's out_of_range throw."""


def scan_list(nodes, root):
    """Circular-list scan.

    nodes: id -> {"next": id, "a": int, "b": int, "flag": int}.
    root: the sentinel id; nodes[root]["next"] is the first node.
    Returns (mn, mx) over qualifying nodes, or None when no node
    qualifies (empty list, all flagged, or all zero values).
    """
    nodes = _nodes(nodes)
    root = _id(root, "root")
    # Only the root's link is read here; its a/b/flag stay unread.
    start = _id(_field(_record(nodes, root, "root"), "next", "root"),
                "next")
    if start == root:
        return None
    mn = None
    mx = None
    cur = start
    while True:
        node = _record(nodes, cur)
        # Flag is the single byte at +0x3d; the pair at
        # +0x658/+0x660 are qwords (unsigned minimum).
        if _exact(_field(node, "flag", "node"), "flag") & 0xFF == 0:
            a = _exact(_field(node, "a", "node"), "a") & MASK64
            b = _exact(_field(node, "b", "node"), "b") & MASK64
            v = a if a < b else b
            if v != 0:
                mn = v if mn is None or v < mn else mn
                mx = v if mx is None or v > mx else mx
        cur = _id(_field(node, "next", "node"), "next")
        if cur == root:
            break
    if mn is None:
        return None
    return (mn, mx)


def quotient(min_value):
    """The routine's multiply-shift quotient from mn.

    rbx = mn + 99 (mod 2^64); rdx = rbx >> 2; rdx:rax = MAGIC * rdx;
    result = (rdx:rax >> 64) >> 2. Ordinary values give
    floor((mn + 99) / 100); the wrap corner gives 0.
    """
    rbx = ((_exact(min_value, "min value") & MASK64) + 0x63) & MASK64
    rdx = rbx >> 2
    return ((MAGIC * rdx) >> 64) >> 2


def _check(node, nodes, sentinel):
    if node == sentinel:
        raise OutOfRange("walk backed up to the sentinel")
    record = _record(nodes, node, "end node")
    if _exact(_field(record, "kind", "end node"), "kind") & 0xFF > 3:
        raise OutOfRange("end node kind above 3")
    return ("found", node)


def _links(record):
    # Both link loads happen before the kind branch, so both ids
    # are read (and checked) at this point; None is the null link.
    nxt = _field(record, "nxt", "node")
    down = _field(record, "down", "node")
    return (None if nxt is None else _id(nxt, "nxt"),
            None if down is None else _id(down, "down"))


def walk_chain(nodes, head, sentinel):
    """The routine's chain walk, step for step.

    nodes: id -> {"kind": int, "nxt": id | None, "down": id | None}.
    head: the [H+0x1790] node id, or None for a null head.
    sentinel: the H+0x1788 id (never a node).
    Returns ("found", node_id); raises OutOfRange on the throw paths.
    """
    if head is None:
        raise OutOfRange("null walk head")
    nodes = _nodes(nodes)
    rcx = _id(head, "head")
    sentinel = _id(sentinel, "sentinel")
    rdx = sentinel
    while True:
        # Outer loop head (0x5d524a8).
        record = _record(nodes, rcx)
        kind = _exact(_field(record, "kind", "node"), "kind") & 0xFF
        rsi, rax = _links(record)
        if kind > 2:
            # Step via +0x10 (0x5d524d0).
            if rsi is None:
                return _check(rcx, nodes, sentinel)
            rdx = rcx
            rcx = rsi
            continue
        if rax is None:
            return _check(rdx, nodes, sentinel)
        rcx = rax
        # Inner loop (0x5d524b6).
        while True:
            record = _record(nodes, rcx)
            kind = _exact(_field(record, "kind", "node"), "kind") & 0xFF
            rsi, rax = _links(record)
            if kind <= 2:
                if rax is None:
                    return _check(rdx, nodes, sentinel)
                rcx = rax
                continue
            # Kind > 2: step via +0x10 (0x5d524d0).
            if rsi is None:
                return _check(rcx, nodes, sentinel)
            rdx = rcx
            rcx = rsi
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
