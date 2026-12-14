"""Node #115 chain-walk getters 0x5eee5d0 / 0x5eee660 / 0x5eee6f0 with their
shared head helper 0x5eee5b0.

RE-001 work item. The head helper projects the chain head out of the outer
object:

    head(outer) = [[outer + 0x788] + 0x6b0]

Each getter takes (outer, out) and walks the chain linked through each
node's +0x38 field. A node carries one virtual slot: the qword at its
vtable + SLOT, where SLOT is 0x70, 0x78, or 0x98 depending on the getter.
The walk rule, stated literally from the disassembly, is the same for all
three getters (only the slot offset and the sentinel differ):

    prev = SENTINEL[slot]          # runtime value of the getter's global
    node = head
    if node is None: return 0      # *out is NOT written on this path
    for i in range(5):             # at most five nodes are touched
        t = slot(node)
        if i == 4 or t != prev:    # first differing slot wins; the 5th
            *out = t(node)         # node's slot is called unconditionally
            return 1
        prev = t
        node = node.next

So the getter invokes the first slot in the chain that differs from the
previous slot (the head node's slot is compared against the sentinel),
or the fifth node's slot when the first four all match their predecessor.
The invoked slot is a class-dependent virtual function: the model takes
it as a callable, exactly as the binary takes it from the node's vtable.
The sentinel itself is a real function in the binary (see records.json):
its RELATIVE relocation resolves the getter's global to 0x5d2efc0
(slot 0x70), 0x5d2ef10 (slot 0x78), or 0x5d2f070 (slot 0x98), and each
sentinel function begins by stepping to the +0x38 next node and comparing
that node's slot against the same global -- the default-delegation shape
the getters' unrolled walk mirrors. The domain meaning of the chain, the
head, and the slots is not claimed; only the walk rule is.

The model takes plain data: an outer dict {"member788": {"head6b0": node}}
where a node is {"slot_id": int, "handler": callable, "next": node | None}.
A missing key raises KeyError, mirroring the native code's unchecked
dereferences. A chain that runs out of nodes before the walk resolves
raises ValueError: the native code would dereference a null vtable
pointer there, so the model refuses rather than inventing a result.
"""

SENTINELS = {0x70: 0x5D2EFC0, 0x78: 0x5D2EF10, 0x98: 0x5D2F070}

MASK64 = (1 << 64) - 1

MAX_NODES = 5


def _exact_qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value & MASK64


def _check_out(out):
    # `out` models the rsi pointer to one qword cell: only a
    # one-element list is that cell. A dict or a longer list
    # silently absorbed the store at key/index 0 in earlier
    # models of this run (see the chain-length getter), so the
    # shape is refused before any slot is invoked.
    if type(out) is not list or len(out) != 1:
        raise ValueError("out is not a one-element list: %r" % (out,))


def _is_null_ptr(value):
    if isinstance(value, bool):
        raise ValueError("node is not a pointer value: %r" % (value,))
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def head_value(outer):
    """Head helper 0x5eee5b0: [[outer + 0x788] + 0x6b0]."""
    return outer["member788"]["head6b0"]


def run_getter(outer, slot_offset, out):
    """Run one chain-walk getter. `out` is a 1-element list holding *out.

    Returns 1 and stores the invoked slot's result on success, or 0 with
    `out` untouched when the head is null. `slot_offset` must be one of
    0x70, 0x78, 0x98.
    """
    # The slot offset selects a vtable qword slot: read it as
    # an exact integer. A float spelling (112.0) hashes and
    # compares equal to 0x70 in the sentinel table and silently
    # selected that slot.
    if type(slot_offset) is not int:
        raise ValueError("slot_offset is not an exact integer: %r"
                         % (slot_offset,))
    sentinel = SENTINELS[slot_offset]
    node = head_value(outer)
    if _is_null_ptr(node):
        return 0
    _check_out(out)
    prev = sentinel
    for i in range(MAX_NODES):
        if _is_null_ptr(node):
            raise ValueError("chain exhausted before the walk resolved")
        # The slot is the qword at vtable + SLOT, so compare it
        # at 64-bit width: a slot value differing from the
        # sentinel only above bit 63 is the same qword and the
        # walk continues instead of invoking this node.
        slot_id = _exact_qword(node["slot_id"], "slot_id")
        if i == MAX_NODES - 1 or slot_id != prev:
            result = node["handler"](node)
            # The store is a qword write: bool/float results are
            # malformed qwords and refuse with out untouched.
            # Integer results mask; opaque tokens (the model
            # stand-in for a pointer result, e.g. None) pass.
            if isinstance(result, (bool, float, complex)) or (
                    isinstance(result, int) and type(result) is not int):
                # An int subclass is not an opaque token: stored
                # raw it spells a different value than the masked
                # qword (its own __and__ is never the mask here).
                raise ValueError("handler result is not a qword: %r"
                                 % (result,))
            out[0] = result & MASK64 if type(result) is int else result
            return 1
        prev = slot_id
        node = node["next"]
    raise AssertionError("unreachable")
