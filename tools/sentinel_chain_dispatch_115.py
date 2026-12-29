"""Node #115 sentinel chain dispatch 0x5d2efc0 / 0x5d2ef10 / 0x5d2f070.

RE-001 work item. These three functions are the default (sentinel)
implementations of the three vtable slots mapped by the chain-walk
getters: slot 0x70, slot 0x78, and slot 0x98. Each sentinel's global
holds its own address at runtime (R_X86_64_RELATIVE relocation), so a
node whose slot equals the sentinel is a node that still uses the
default implementation.

Each sentinel takes a chain node in rdi and walks the chain linked
through each node's +0x38 field. The walk rule, stated literally from
the disassembly, is identical for all three sentinels (only the slot
offset and the sentinel identity differ):

    prev = SENTINEL[slot]          # the sentinel's own address
    node = receiver
    for i in range(1, 10):         # at most nine nodes are touched
        node = node.next
        t = slot(node)
        if i == 9 or t != prev:    # first differing slot wins; the 9th
            return t(node)          # node's slot is taken unconditionally
        prev = t

The differing slot is tail-jumped to, so every argument the sentinel
received passes through to it unchanged, with rdi replaced by the
differing node. The receiver's own slot is never read: the walk starts
at the receiver's +0x38 successor. The domain meaning of the chain
and the slots is not claimed; only the dispatch rule is.

The model takes plain data: a node is {"slot_id": int,
"handler": callable, "next": node | None}. A missing key raises
KeyError, mirroring the native code's unchecked dereferences. A chain
that runs out of nodes before the walk resolves raises ValueError:
the native code would dereference a null vtable pointer there, so the
model refuses rather than inventing a result.
"""

from types import MappingProxyType

# Read-only: these pin each sentinel's own address; rewriting one
# would change which slot counts as "still the default".
SENTINELS = MappingProxyType({0x70: 0x5D2EFC0, 0x78: 0x5D2EF10,
                              0x98: 0x5D2F070})

MAX_NODES = 9

MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a vtable slot field at native qword width."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _field(node, name):
    # Only an exact str key is the stored node field: a
    # str-subclass key hash-equals the documented name, so
    # node[name] spelled next/slot_id/handler from a field
    # nobody stored under that name. A missing exact field
    # keeps the documented KeyError fault mirroring.
    for key in node:
        if type(key) is str and key == name:
            return node[key]
    raise KeyError(name)


def run_sentinel(receiver, slot_offset):
    """Run one sentinel dispatch. `slot_offset` must be 0x70, 0x78, or 0x98.

    Returns the result of the first slot that differs from its
    predecessor (the first node's slot is compared against the
    sentinel itself), or of the ninth node's slot when the first
    eight all match their predecessor.
    """
    if type(slot_offset) is not int:
        raise ValueError("slot_offset must be an exact integer")
    # The walk touches at most nine nodes and takes the ninth
    # unconditionally: a rebound MAX_NODES=1 dispatched the
    # first node even when its slot was still the sentinel,
    # and a larger value walked past the ninth node the
    # binary never reaches.
    if type(globals().get("MAX_NODES")) is not int or \
            globals().get("MAX_NODES") != 9:
        raise ValueError("MAX_NODES constant is not the nine-node bound")
    sentinel = SENTINELS[slot_offset]
    # Nodes are the documented plain dicts: a dict subclass can
    # answer "next"/"slot_id"/"handler" differently from what it
    # holds, fabricating a chain the walk never linked.
    if type(receiver) is not dict:
        raise ValueError("receiver must be an exact node dict")
    node = receiver
    prev = sentinel
    for i in range(1, MAX_NODES + 1):
        node = _field(node, "next")
        if node is not None and type(node) is not dict:
            raise ValueError("chain node must be an exact node dict")
        if node is None:
            raise ValueError("chain exhausted before the dispatch resolved")
        slot_id = _qword("slot_id", _field(node, "slot_id"))
        if i == MAX_NODES or slot_id != prev:
            handler = _field(node, "handler")
            if not callable(handler):
                raise ValueError("handler must be callable")
            return handler(node)
        prev = slot_id
    raise AssertionError("unreachable")
