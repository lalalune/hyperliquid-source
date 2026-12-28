"""Python model of node #115 routine 0x5d54630 (RE-001 work item).

The routine appends a freshly allocated 0x48-byte node to the holder's
anchored list, after walking a five-deep handler chain to produce the
node's payload. The model follows the disassembly literally: every
conditional call, field write and link step below is a line in the
whole-function excerpt research/work-items/RE-001-node-link-54630-115/
main.txt. Mutex helpers are recorded by call shape only; their
internal bodies are not pinned here.

Arguments (System V): rdi = holder, esi = one byte stored at node
+0x40, edx = flag byte selecting the mutex entry helper.

Chain walk (holder +0x540 head, +0x20 next link, +0xc0 slot):
  node 0's slot is compared against the qword at 0x64ed3e8; each
  later node's slot is compared against the previous node's slot.
  The first node whose slot differs has its slot called; if all four
  compared slots match, the fifth node's slot is called
  unconditionally. The called handler receives (out_pair, node,
  aux_slot): it fills the two-element out pair and the aux slot.

After the produce call the out pair's second element is freed with
delete[] when non-null, and the aux value becomes node +0x30.

Mutex entry: flag != 0 calls 0x606ca40 on holder +0x700, flag == 0
calls 0x60d5390 on the same object. Only the flag's low byte is
tested (``mov %edx,%r12d`` at 0x5d5463d, ``test %r12b,%r12b`` at
0x5d54718 and 0x5d547b4), so a flag of 0x100 takes the flag-clear
arm on every path, including the release gate. If holder +0xc98
is zero the node
is destroyed through its vtable slot 0x20 (relocation value
0x5d54f30) and NULL is returned; on that path the flag != 0 case
first calls 0x60d52f0 (release), while the flag == 0 case destroys
directly with no release call. That asymmetry is literal.

Otherwise node +0x08 is: the return of the holder's slot-0x480
function when that slot differs from the qword at 0x64ed550;
[[holder +0x68] + 0x120] when holder +0x17b2 is zero; else
[[holder +0x68] + 0x108].

Node layout: +0x00 vptr 0x64c92d0, +0x10 = 1, +0x18 =
holder +0x11e0, +0x20 = [holder +0x11f8] (anchor tail), +0x28 =
holder +0x11e0, +0x30 = aux, +0x38 = -1, +0x40 = esi byte.
Splice (literal): [tail + 0x20] = node, [tail + 0x18] = node,
holder +0x1228 count += 1 (``addq`` at 0x5d547ac, wrapping at
64 bits). On success with flag != 0 the routine
calls 0x60d52f0 (release) and returns the node; with flag == 0 it
returns the node with no release call.
"""

from decimal import Decimal
from fractions import Fraction

VPTR = 0x64C92D0
NODE_SIZE = 0x48
CHAIN_HEAD_OFFSET = 0x540
MUTEX_OFFSET = 0x700
COUNT_OFFSET = 0x1228
GLOBAL_SLOT_ADDR = 0x64ED3E8
GLOBAL_SLOT480_ADDR = 0x64ED550
MASK64 = (1 << 64) - 1


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _byte(value, name):
    return _exact(value, name) & 0xFF


def _qword(value, name):
    return _exact(value, name) & MASK64


def _is_null_pointer(value):
    """A pointer qword is null as None, 0, or 2**64 wrapping to 0;
    opaque non-integer tokens stay live."""
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque token: False, 0.0 and Decimal(0)
    # hash/compare as the null qword (True/1.0 as qword 1) yet
    # read as a live out-pair pointer and were freed with
    # delete[]. Refuse them instead of freeing.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("out pair pointer must be an exact integer")
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _field(obj, name):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    # Only an exact str key in the instance dict is the stored
    # field: subscript also found a str-subclass key
    # hash-equal to chain_head/global_slot/slot_id/next/
    # slot_fn/freed/mutex_calls/c98_nonzero/slot480_value/
    # count, so the chain walk, the called handler, and
    # the splice count were read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r" % (type(obj).__name__, name))


class Node:
    """One list node. slot_id is the comparable +0xc0 function value;
    slot_fn is the opaque handler callable behind that value."""

    def __init__(self, slot_id=None, slot_fn=None, next_node=None):
        self.slot_id = slot_id
        self.slot_fn = slot_fn
        self.next = next_node
        self.vptr = None
        self.f10 = None
        self.f08 = None
        self.f18 = None
        self.f20 = None
        self.f28 = None
        self.f30 = None
        self.f38 = None
        self.f40 = None


class Holder:
    def __init__(self, chain_head, global_slot, c98_nonzero,
                 slot480_value, slot480_global, slot480_fn,
                 flag_17b2_zero, obj68_108, obj68_120,
                 anchor_addr, anchor_tail):
        self.chain_head = chain_head
        self.global_slot = global_slot
        self.c98_nonzero = c98_nonzero
        self.slot480_value = slot480_value
        self.slot480_global = slot480_global
        self.slot480_fn = slot480_fn
        self.flag_17b2_zero = flag_17b2_zero
        self.obj68_108 = obj68_108
        self.obj68_120 = obj68_120
        self.anchor_addr = anchor_addr
        self.anchor_tail = anchor_tail
        self.count = 0
        self.mutex_calls = []
        self.freed = []
        self.destroyed = []


def _slot_eq(a, b):
    # Slot values are qwords at node +0xc0; opaque non-integer
    # stand-ins compare by identity/equality as before. An int
    # subclass (bool included) is not the exact qword spelling:
    # its __and__/__eq__ could lie about the stored value.
    if any(isinstance(v, (int, float, complex, Decimal, Fraction))
           and type(v) is not int for v in (a, b)):
        raise ValueError("slot value must be an exact integer")
    if type(a) is int and type(b) is int:
        return a & MASK64 == b & MASK64
    return a == b


def walk_chain(head, global_slot):
    """Return the chain node whose handler the routine calls."""
    node = head
    prev = global_slot
    for i in range(5):
        # Exact nodes only: a Node subclass spells slot_id/next
        # through properties, and a non-node crashes raw on the
        # slot read instead of refusing.
        if type(node) is not Node:
            raise ValueError("chain node must be an exact Node")
        if i == 4:
            return node
        slot_id = _field(node, "slot_id")
        if not _slot_eq(slot_id, prev):
            return node
        prev = slot_id
        node = _field(node, "next")
    raise AssertionError("chain shorter than five nodes")


def link_node(holder, byte_arg, flag):
    """Run the routine. Returns the new Node, or None on destroy."""
    # Exact holder: a Holder subclass spells chain_head and the
    # outcome fields, and can drop the freed/mutex/destroyed
    # appends and the count store through properties.
    if type(holder) is not Holder:
        raise ValueError("holder must be an exact Holder")
    # The byte/flag arguments and the c98 outcome spelling
    # are model inputs, not native registers: validate them
    # before the handler runs. A malformed byte otherwise
    # raised only at the node +0x40 store, after the handler
    # had run, the out-pair second element was freed, the
    # mutex was entered and the tail splice stores had
    # already linked a half-built node (count never bumped,
    # release never called); a malformed flag/c98 likewise
    # raised after the handler and free. The c98 value is
    # re-read and re-checked after the handler below, as
    # before, so a handler store is still seen.
    _byte(byte_arg, "byte argument")
    _byte(flag, "flag byte")
    if type(_field(holder, "c98_nonzero")) is not bool:
        raise ValueError("c98_nonzero must be an exact bool")
    chain_node = walk_chain(_field(holder, "chain_head"),
                            _field(holder, "global_slot"))
    slot_fn = _field(chain_node, "slot_fn")
    if not callable(slot_fn):
        raise ValueError("slot handler must be callable")
    out_pair = [None, None]
    aux = [None]
    slot_fn(out_pair, chain_node, aux)
    if not _is_null_pointer(out_pair[1]):
        _field(holder, "freed").append(out_pair[1])
    node = Node()
    node.vptr = VPTR
    node.f10 = 1
    flag = _byte(flag, "flag byte")
    if flag != 0:
        _field(holder, "mutex_calls").append(("acquire_606ca40", MUTEX_OFFSET))
    else:
        _field(holder, "mutex_calls").append(("entry_60d5390", MUTEX_OFFSET))
    # The c98 outcome is a bool: "false"/[0]/2 spelled it
    # through truthiness and took the splice arm.
    c98_nonzero = _field(holder, "c98_nonzero")
    if type(c98_nonzero) is not bool:
        raise ValueError("c98_nonzero must be an exact bool")
    if not c98_nonzero:
        if flag != 0:
            _field(holder, "mutex_calls").append(("release_60d52f0", MUTEX_OFFSET))
        _field(holder, "destroyed").append(node)
        return None
    if not _slot_eq(_field(holder, "slot480_value"),
                    _field(holder, "slot480_global")):
        slot480_fn = _field(holder, "slot480_fn")
        if not callable(slot480_fn):
            raise ValueError("slot480 handler must be callable")
        node.f08 = slot480_fn(holder)
    elif type(_field(holder, "flag_17b2_zero")) is not bool:
        # Read only on this arm: truthiness spelled the zero
        # flag and selected the +0x120 field.
        raise ValueError("flag_17b2_zero must be an exact bool")
    elif _field(holder, "flag_17b2_zero"):
        node.f08 = _field(holder, "obj68_120")
    else:
        node.f08 = _field(holder, "obj68_108")
    tail = _field(holder, "anchor_tail")
    # The splice writes through the tail: an exact Node only,
    # a subclass can drop the f18/f20 stores, and a non-node
    # crashes raw on them.
    if type(tail) is not Node:
        raise ValueError("anchor tail must be an exact Node")
    # Anchor address is stored as a qword.
    anchor_addr = _field(holder, "anchor_addr")
    if (isinstance(anchor_addr,
                   (int, float, complex, Decimal, Fraction))
            and type(anchor_addr) is not int):
        raise ValueError("anchor address must be an exact integer")
    anchor = anchor_addr & MASK64 \
        if type(anchor_addr) is int \
        else anchor_addr
    node.f18 = anchor
    node.f20 = tail
    node.f28 = anchor
    node.f30 = aux[0]
    node.f38 = -1
    node.f40 = _byte(byte_arg, "byte argument")
    tail.f20 = node
    tail.f18 = node
    holder.count = (_qword(_field(holder, "count"),
                           "holder count") + 1) & MASK64
    if flag != 0:
        _field(holder, "mutex_calls").append(("release_60d52f0", MUTEX_OFFSET))
    return node
