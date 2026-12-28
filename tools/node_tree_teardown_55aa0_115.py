"""Python model of node #115 routine 0x5d55aa0 (RE-001 work item).

The routine destroys a structure of 0x38-byte nodes reachable from a
root through two links: +0x18 (down: the subtree destroyed before
the node itself) and +0x10 (next: the sibling followed after the
node itself is destroyed). Each node carries a refcounted payload
at +0x30, released through the shared helper 0x5d350c0 when
non-null and skipped when null.

The model follows the disassembly literally: a null root returns
immediately; for each node in the +0x10 chain starting at the root,
the +0x18 subtree is destroyed first, then the node's payload is
released (when non-null), then the node itself is sized-deleted
with size 0x38, then the chain moves to the next +0x10 node. The
binary unrolls the first levels of the +0x18 descent inline and
uses its single self-recursive call at 0x5d55b40 for deeper chains;
the observable event order is the post-order above regardless of
unrolling. The routine keeps no visited set, so the model assumes
the links form a tree (each node reached exactly once), as recorded
in the packet.

Arguments (System V): rdi = root node.

Per-node teardown, in order:
  release [node +0x30] through 0x5d350c0 when non-null
  sized delete of the node itself with size 0x38 via _ZdlPvm
"""

import numbers

NODE_SIZE = 0x38
MASK64 = (1 << 64) - 1


def _payload(value):
    # The +0x30 payload is a qword pointer: an exact integer spelling
    # reads masked and a wide zero is the null that skips release.
    # An int subclass (bool included) is not a pointer spelling: it
    # used to fall through and be released as-is, so a wide-zero
    # subclass released instead of reading as null. Any other object
    # is a payload identity and is released unchanged.
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    if isinstance(value, numbers.Number):
        # Bool/int-subclass already refused here; float, complex,
        # Decimal and Fraction spellings are numeric too: 0.0 and
        # Decimal(0) compare equal to the null payload yet were
        # released as a live +0x30 payload instead of refusing.
        raise ValueError("payload is not a pointer value")
    return value


def _link(value):
    # The root and the +0x18/+0x10 links are qword pointers tested at
    # full width (0x5d55ab3, 0x5d55ac9, 0x5d55d1c and their unrolled
    # copies): a zero qword, wide zero included, is the null link.
    # Anything else is left for _node_slots to accept or refuse.
    if type(value) is int and value & MASK64 == 0:
        return None
    return value


def _node_slots(node):
    """Snapshot (payload, down, next) from an exact Node.

    A Node subclass (or any duck-typed object) can spell the slots
    with properties that change between the validation read and the
    emit read, and a missing slot used to raise AttributeError
    mid-teardown. Only a plain Node carrying all three slots in a
    plain dict is read, exactly once.
    """
    if type(node) is not Node:
        raise ValueError("node must be an exact Node or None")
    state = object.__getattribute__(node, "__dict__")
    if type(state) is not dict:
        raise ValueError("node slots must be a plain dict")
    # Slot names are exact str keys: a str-subclass key in the
    # instance dict hash-equals the slot name, so membership and
    # the set comparison below both spelled a slot nobody stored
    # under its documented name.
    for slot in ("payload", "down", "next"):
        if not any(type(key) is str and key == slot for key in state):
            raise ValueError("node is missing slot %r" % slot)
    if set(state) != {"payload", "down", "next"} or any(
            type(key) is not str for key in state):
        raise ValueError("node carries extra slots")
    return state["payload"], _link(state["down"]), _link(state["next"])
RELEASE_HELPER = 0x5D350C0


class Node:
    """One 0x38-byte node: down (+0x18), next (+0x10), payload (+0x30)."""

    def __init__(self, payload=None, down=None, next=None):
        self.payload = payload
        self.down = down
        self.next = next



def destroy(root, emit):
    """Destroy the structure rooted at root, emitting events in order.

    emit receives ("release", payload) for each non-null payload and
    ("free", node, 0x38) for each node, in the routine's post-order.
    A null root emits nothing. A root or link is a Node, or null
    spelled as None or as an exact integer that is zero at qword width.

    The whole tree is validated and snapshotted before the first
    event is emitted: a malformed node anywhere (a bool/int-subclass
    payload, a non-Node link, a missing slot) refuses with ValueError
    and nothing emitted, instead of freeing the valid prefix first.
    Because events are snapshotted, emit mutating the tree cannot
    change the remaining teardown.
    """
    if not callable(emit):
        raise TypeError("emit must be callable")
    events = []
    seen = set()
    payloads = []
    root = _link(root)

    # Walk with an explicit stack instead of recursing on the +0x18
    # (down) link: a down chain deeper than Python's recursion limit
    # used to raise RecursionError before any event was emitted.
    # Entries are (node, payload, is_emit): visit entries
    # validate/snapshot the node, then push, in reverse
    # order, the +0x10 (next) visit, this node's emit, and the
    # down-subtree visit, preserving validation order and the
    # down -> release -> free 0x38 -> next event order exactly.
    if root is not None:
        stack = [(root, None, False)]
        while stack:
            node, payload, is_emit = stack.pop()
            if is_emit:
                if payload is not None:
                    events.append(("release", payload))
                events.append(("free", node, NODE_SIZE))
                continue
            if id(node) in seen:
                raise ValueError("node revisited")
            seen.add(id(node))
            payload, down, nxt = _node_slots(node)
            payload = _payload(payload)
            if payload is not None:
                payloads.append(payload)
            if nxt is not None:
                stack.append((nxt, None, False))
            stack.append((node, payload, True))
            if down is not None:
                stack.append((down, None, False))
    # A payload identity that is itself a node of this tree
    # aliases two allocations the routine treats as distinct:
    # the +0x30 payload is released through 0x5d350c0 and the
    # node is then sized-deleted at 0x38, so a self-payload was
    # released and freed as one allocation, and a descendant
    # payload was released after that descendant had already
    # been freed. Refuse before any event is emitted, like the
    # revisited-node gate; a shared (refcounted) payload and a
    # foreign identity token stay legitimate.
    if any(id(payload) in seen for payload in payloads):
        raise ValueError("payload aliases a tree node")
    for event in events:
        emit(event)
