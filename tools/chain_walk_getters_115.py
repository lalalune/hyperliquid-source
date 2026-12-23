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

from decimal import Decimal
from fractions import Fraction
from types import MappingProxyType

# Pinned read-only: the sentinels are the RELATIVE addends of the
# getters' .got globals, so a caller rewriting, deleting, or
# adding an entry must not change which slot a later walk treats
# as the default (or invent a fourth getter offset).
SENTINELS = MappingProxyType(
    {0x70: 0x5D2EFC0, 0x78: 0x5D2EF10, 0x98: 0x5D2F070})

MASK64 = (1 << 64) - 1

MAX_NODES = 5

def _pinned(name, expected):
    # SENTINELS holds the three getters' RELATIVE
    # sentinel values (slots 0x70/0x78/0x98), MASK64
    # the slot/result qword width and MAX_NODES the
    # five-node unrolled bound: rebound, a different
    # slot counted as the default, slots compared at
    # another width, or the fifth node was no longer
    # the unconditional call.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('SENTINELS', MappingProxyType({0x70: 0x5D2EFC0, 0x78: 0x5D2EF10, 0x98: 0x5D2F070}))
    _pinned('MASK64', (1 << 64) - 1)
    _pinned('MAX_NODES', 5)




def _exact_qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value & MASK64


def _is_null_ptr(value):
    if isinstance(value, bool):
        raise ValueError("node is not a pointer value: %r" % (value,))
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _exact_dict(value, what, allowed):
    # The outer, member and node records are the plain dicts
    # of the documented shapes. A list or string record
    # crashes raw on its first field read and a dict subclass
    # spells its reads; a missing field keeps its KeyError,
    # mirroring a fault on a record the model was not handed.
    if type(value) is not dict or any(
            type(key) is not str for key in value) or not (
            set(value) <= allowed):
        raise ValueError("%s must be an exact dict" % what)
    return value


def head_value(outer):
    """Head helper 0x5eee5b0: [[outer + 0x788] + 0x6b0]."""
    return _exact_dict(_exact_dict(outer, "outer", {"member788"})["member788"], "member", {"head6b0"})["head6b0"]


def run_getter(outer, slot_offset, out):
    """Run one chain-walk getter. `out` is a 1-element list holding *out.

    Returns 1 and stores the invoked slot's result on success, or 0 with
    `out` untouched when the head is null. `slot_offset` must be one of
    0x70, 0x78, 0x98.
    """
    # The slot offset is one of the three exact vtable offsets:
    # a float spelling hashes and compares equal to the offset
    # it aliases (112.0 selects the 0x70 sentinel) and a bool
    # or string spelling is not an offset at all. An unknown
    # exact offset keeps its KeyError from the sentinel table.
    _pinned_constants()
    if type(slot_offset) is not int:
        raise ValueError("slot_offset must be an exact integer")
    sentinel = SENTINELS[slot_offset]
    node = head_value(outer)
    if _is_null_ptr(node):
        return 0
    prev = sentinel
    for i in range(MAX_NODES):
        if _is_null_ptr(node):
            raise ValueError("chain exhausted before the walk resolved")
        _exact_dict(node, "node", {"slot_id", "handler", "next"})
        # The slot is the qword at vtable + SLOT, so compare it
        # at 64-bit width: a slot value differing from the
        # sentinel only above bit 63 is the same qword and the
        # walk continues instead of invoking this node.
        slot_id = _exact_qword(node["slot_id"], "slot_id")
        if i == MAX_NODES - 1 or slot_id != prev:
            # This arm stores to *out, so the store target and
            # the slot callable are checked here, before the
            # slot runs: out is the documented one-element list
            # (a dict silently takes the store at key 0, an
            # empty list crashes raw after the slot's side
            # effects), and a non-callable handler crashes raw
            # where the walk calls it. The null-head path and
            # non-winning nodes never touch either.
            if type(out) is not list or len(out) != 1:
                raise ValueError("out must be an exact one-element list")
            if not callable(node["handler"]):
                raise ValueError("handler must be callable")
            result = node["handler"](node)
            # The store is a qword write: bool/float/complex and
            # Decimal/Fraction results are malformed qwords and
            # refuse with out untouched (Decimal(0)/Fraction(0)
            # compare equal to the null qword and Decimal(1)/
            # Fraction(1) to qword 1, so they must not be stored
            # as opaque tokens). Integer results mask; opaque
            # tokens (the model stand-in for a pointer result,
            # e.g. None) pass.
            if isinstance(result, (bool, float, complex, Decimal,
                                   Fraction)):
                raise ValueError("handler result is not a qword: %r"
                                 % (result,))
            if isinstance(result, int) and type(result) is not int:
                # An int subclass is not the exact qword either:
                # it would be stored unmasked as an opaque token
                # instead of the qword it spells.
                raise ValueError("handler result is not a qword: %r"
                                 % (result,))
            # The handler may have resized ``out`` while it ran;
            # refuse a store target that is no longer the
            # one-element list instead of crashing raw with
            # IndexError on a cleared list or storing into a
            # longer list the caller did not spell.
            if type(out) is not list or len(out) != 1:
                raise ValueError("out must be an exact one-element list")
            out[0] = result & MASK64 if type(result) is int else result
            return 1
        prev = slot_id
        node = node["next"]
    raise AssertionError("unreachable")
