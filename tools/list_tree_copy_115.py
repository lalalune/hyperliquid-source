"""Python model of node #115's recursive list-tree copy at 0x5d4caa0.

RE-001 work item: research/work-items/RE-001-list-tree-copy-115/.
The routine takes a source list head in rdi and a link value in
rsi, and returns the head copy in rax. Each node is 0x30 bytes.
For every copied node the routine allocates one fresh 0x30-byte
node (PLT 0x63f0dd0, ``_Znwm``), copies the source +0x00 dword
and the 16 tail bytes at +0x20..+0x2f, sets +0x10 and +0x18 to 0,
then fills them in: +0x08 is the incoming link for the head copy,
the previous copy for a sibling copy, and the copy of the parent
node for a child-list head copy; +0x18 becomes the recursive copy
of the source node's child list, or stays 0 when that list is
null; +0x10 links each sibling copy to the next. The source
node's own +0x08 is never read, and the +0x04..+0x07 bytes are
neither read nor written, so a copy carries no value there.

Walk order, stated literally: copy the head node, then copy its
whole child list, then walk the source +0x10 chain in order,
copying each sibling (linking it to the previous copy) and its
child list before moving on. Allocation order for a head A with
next B and child list C -> D (D having child E) is A, C, D, E, B.

The routine assumes a non-null source head: its first
instructions dereference the source node, and the only observed
caller guards a null head before calling. A null head therefore
raises ValueError instead of being silently modelled. A missing
node, a missing field, or a source cycle likewise raises
ValueError; the binary would loop or fault on such input.

On an allocation failure, the binary's landing pad tears down
the partial head copy held in r12 with the list-tree teardown
(0x5d4c8d0, post-order: child list, then node, then sibling)
and rethrows. Each nested copy invocation tears down its own
partial head first, innermost first. The model mirrors that:
an allocation failure raises CopyFailed, whose ``deletes``
attribute is the ordered list of ``(node_address, 0x30)`` teardown
deletes, innermost invocation first. Failure is modelled only
once a head copy exists; a failure on the very first allocation
of an invocation leaves that invocation with no head copy to
tear down.
"""


def _discard_strict(container, element):
    """container.discard(element) refusing an empty str element.

    A computed element name that silently collapsed to "" never
    identifies a real member: set.discard("") quietly does nothing
    (when "" is not a member), so the caller believes the element
    was removed while the real member stays in the set. Reject an
    empty str element; every other call delegates unchanged,
    including discard's tolerance of absent non-empty elements.
    """
    if isinstance(element, str) and not element:
        raise ValueError("discard element is empty; refusing silent no-op removal from %r" % (container,))
    return container.discard(element)


MASK64 = (1 << 64) - 1

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value



class CopyFailed(Exception):
    """An allocation failure, carrying the teardown deletes."""

    def __init__(self, deletes):
        super().__init__("list-tree copy failed after %d teardown deletes"
                         % len(deletes))
        self.deletes = deletes


class _AllocFailed(Exception):
    pass


def _require(mapping, key):
    # Exact dict only: a dict subclass can override __getitem__ so
    # repeated reads of one field disagree -- site_tails checks
    # entry["next"] for non-zero and then re-reads it to advance,
    # so a flipping subclass walks to an address that was never
    # the checked link. The node/copy maps are plain records.
    # Only an exact-type key is the stored entry: a float/bool/
    # int-subclass address key hash-equals the qword address
    # (1.0 and True both spell address 1), and a str-subclass
    # field key hash-equals the documented field name, so
    # mapping[key] spelled a node/copy/field nobody stored
    # under that exact key.
    if type(mapping) is dict:
        for stored in mapping:
            if type(stored) is type(key) and stored == key:
                return mapping[stored]
    raise ValueError("missing field %r" % (key,))


def _exact_keys(entry, allowed, what):
    if any(type(key) is not str for key in entry) or not (
            set(entry) <= allowed):
        raise ValueError("%s carries undocumented keys" % what)


def _destroy(copies, head, deletes):
    """Post-order teardown of a copy chain: child, node, sibling."""
    # Explicit stack, not recursion on the child link: this
    # cleanup runs inside copy_list's failure path, already deep
    # in the recursive copy, so a child chain a few hundred deep
    # raised RecursionError here and masked the CopyFailed the
    # caller was owed. Frames are ("walk", address) to enter a
    # node and ("delete", address) after its child subtree; the
    # next sibling is entered only after the delete frame.
    stack = [("walk", _exact(head, "copy address") & MASK64)]
    while stack:
        kind, node = stack.pop()
        if kind == "delete":
            deletes.append((node, 0x30))
            continue
        if node == 0:
            continue
        entry = _require(copies, node)
        child = _exact(_require(entry, "child"), "child address") & MASK64
        next_node = _exact(_require(entry, "next"),
                           "next address") & MASK64
        stack.append(("walk", next_node))
        stack.append(("delete", node))
        stack.append(("walk", child))


def _check_source(nodes, address):
    entry = _require(nodes, address)
    if type(entry) is not dict:
        raise ValueError("node entry must be an exact dict")
    _exact_keys(entry, {"w0", "tail", "next", "child"}, "node entry")
    word = _exact(_require(entry, "w0"), "w0 dword") & 0xFFFFFFFF
    tail = _require(entry, "tail")
    # A multi-dimensional (or 0-d) tail view is C-contiguous
    # yet bytes() flattens it into a 16-byte tail nobody
    # stored flat, like the strided view compacts.
    if type(tail) not in (bytes, bytearray, memoryview) or (
            type(tail) is memoryview and (tail.ndim != 1
                                          or not tail.c_contiguous)):
        raise ValueError("tail of %#x must be 16 bytes" % address)
    # Convert before measuring: len() on a multi-byte-format
    # memoryview counts elements, not the raw tail bytes.
    tail = bytes(tail)
    if len(tail) != 16:
        raise ValueError("tail of %#x must be 16 bytes" % address)
    nxt = _exact(_require(entry, "next"), "next address") & MASK64
    child = _exact(_require(entry, "child"), "child address") & MASK64
    return word, tail, nxt, child


def copy_list(head, nodes, link, alloc):
    """Copy the +0x10 list headed by ``head``.

    ``nodes`` maps a source address to
    ``{"w0": dword, "tail": 16 bytes, "next": addr, "child": addr}``.
    ``link`` is stored verbatim at the head copy's +0x08.
    ``alloc`` is a zero-argument callable returning a fresh copy
    address; any exception it raises counts as an allocation
    failure. Returns ``(head_copy_address, copies)`` where
    ``copies`` maps a copy address to
    ``{"w0", "tail", "prev", "next", "child"}``.
    """
    head = _exact(head, "head address") & MASK64
    link = _exact(link, "link qword") & MASK64
    if head == 0:
        raise ValueError("null source head: the routine dereferences it")
    copies = {}
    active = set()

    # Explicit frame stack, not recursion on the child link: a
    # child chain a few hundred deep raised RecursionError here
    # (the same failure _destroy already avoids in the cleanup
    # path), losing the copy -- or masking the CopyFailed an
    # allocation failure deep in the chain was owed. Each frame
    # is one chain() invocation of the recursive walk, so the
    # allocation order, the per-list seen set, the active set
    # (a node stays active until its child list returns), and
    # the innermost-first teardown deletes on allocation
    # failure are preserved exactly: a frame's head copy is
    # torn down only after every frame inside it, and a parent
    # copy's child link is filled only when the child frame
    # returns, as the recursive assignment did.
    # Frame: [current, seen, head_copy, previous, current_link,
    #         return_to, return_src] -- return_to is the parent
    # copy whose child link this frame's head copy fills (0 for
    # the outermost frame), return_src the parent source node
    # to drop from active when this frame returns.
    frames = [[head, set(), 0, 0, link, 0, 0]]
    head_copy = 0
    try:
        while frames:
            frame = frames[-1]
            current = frame[0]
            if current == 0:
                frames.pop()
                if frame[5] != 0:
                    copies[frame[5]]["child"] = frame[2]
                    _discard_strict(active, frame[6])
                else:
                    head_copy = frame[2]
                continue
            if current in frame[1] or current in active:
                raise ValueError("list-tree cycle through %#x" % current)
            frame[1].add(current)
            active.add(current)
            word, tail, nxt, child = _check_source(nodes, current)
            try:
                fresh = alloc()
            except Exception:
                deletes = []
                for inner in reversed(frames):
                    if inner[2] != 0:
                        _destroy(copies, inner[2], deletes)
                raise CopyFailed(deletes)
            fresh = _exact(fresh, "allocated address") & MASK64
            # _Znwm hands back a fresh non-null block: a zero
            # or repeated address is not a new node. Storing
            # it would overwrite the earlier copy in the map
            # (and a zero head copy reads as no copy at all),
            # silently losing a node instead of refusing.
            if fresh == 0 or fresh in copies:
                raise ValueError(
                    "allocator returned a duplicate or null "
                    "address %#x" % fresh)
            copies[fresh] = {"w0": word, "tail": tail,
                             "prev": frame[4], "next": 0, "child": 0}
            if frame[2] == 0:
                frame[2] = fresh
            if frame[3] != 0:
                copies[frame[3]]["next"] = fresh
            frame[0] = nxt
            frame[3] = fresh
            frame[4] = fresh
            if child != 0:
                frames.append([child, set(), 0, 0, fresh, fresh, current])
            else:
                _discard_strict(active, current)
    except BaseException as exc:
        # An allocator (or source check) raising
        # KeyboardInterrupt/SystemExit is not an allocation
        # failure to convert into CopyFailed: the copies
        # built so far are destroyed innermost-frame-first
        # by the same pad, then the original unwind resumes
        # by identity. Ordinary exceptions keep their
        # existing paths above/below.
        if isinstance(exc, Exception):
            raise
        deletes = []
        for inner in reversed(frames):
            if inner[2] != 0:
                _destroy(copies, inner[2], deletes)
        raise
    return head_copy, copies


def site_tails(copies, head_copy):
    """Post-call walks of the 0x5d80ee3 site's caller.

    Walks the copy's +0x10 chain from the head copy to its last
    node, and the copy's +0x18 chain from the head copy to its
    last node. Returns ``(last_next, last_child)``.
    """
    head_copy = _exact(head_copy, "head copy address") & MASK64
    if head_copy == 0:
        raise ValueError("null head copy")

    def tail(field):
        # Read each link once through _require: indexing the entry
        # directly would bypass the exact-dict record check, and
        # checking then re-reading lets a flipping dict subclass
        # advance to an address that was never the checked link.
        # A visited entry is the full copy record copy_list
        # produces -- exact w0 dword, exact 16-byte tail, exact
        # prev/next/child qwords -- not merely the one link this
        # walk follows: a {next, child}-only entry, a bool w0/prev
        # or a short/list tail is a copy nobody stored. A chain
        # that revisits a node never reaches a last node, so it
        # refuses like a source cycle instead of looping forever.
        node = head_copy
        seen = set()
        while True:
            if node in seen:
                raise ValueError(
                    "copy %s chain cycles through %#x" % (field, node))
            seen.add(node)
            entry = _require(copies, node)
            if type(entry) is not dict:
                raise ValueError("copy entry must be an exact dict")
            _exact_keys(entry, {"w0", "tail", "prev", "next", "child"},
                        "copy entry")
            if set(entry) != {"w0", "tail", "prev", "next", "child"}:
                raise ValueError("copy entry is missing documented fields")
            _exact(_require(entry, "w0"), "w0 dword")
            tail_bytes = _require(entry, "tail")
            if type(tail_bytes) is not bytes or len(tail_bytes) != 16:
                raise ValueError("copy tail must be exactly 16 bytes")
            _exact(_require(entry, "prev"), "prev address")
            _exact(_require(entry, "next"), "next address")
            _exact(_require(entry, "child"), "child address")
            link = _exact(_require(entry, field),
                          "%s address" % field) & MASK64
            if link == 0:
                return node
            node = link

    return tail("next"), tail("child")
