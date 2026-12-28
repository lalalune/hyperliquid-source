"""Model of node #115 routine 0x5d51ea0: guarded chain walk.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes two arguments: a destination pointer in rdi and
a source object pointer in rsi. It returns the destination pointer.
End to end, in order:

1. Gate: read the qwords at source +0x418 and +0x420. When BOTH
   are zero, the destination is zeroed (bytes 0-5 and 8-15; bytes
   6-7 are never written) and the routine returns at once: no
   setup call, no walk, no virtual call, no temp disposal.
2. Setup (only when the gate passes): call 0x60a1500 with
   (source +0x330, source); then call 0x603d410 with (the stack
   temp slot at rsp, the first call's result). Both callees are
   opaque; only the argument lists and order are pinned. The
   second call fills a 32-byte string-shaped temp (pointer at
   +0x00, capacity-or-inline-buffer at +0x10).
3. Chain walk: start from the node at source +0x318 and follow
   each node's +0x48 link. Each node's vtable slot at +0x118 is
   compared with the previous node's slot, where the first node
   is compared with the sentinel qword at 0x64ed1b8. The first
   node whose slot differs from its predecessor's is called
   through that slot with (destination, node, temp slot). If the
   first four nodes all carry the same slot, the fifth node is
   called through its slot unconditionally. At most five nodes
   are visited.
4. Temp disposal, std::string SSO rule: if the temp pointer
   differs from the temp's own +0x10 slot address (heap form),
   delete it with size capacity + 1; inline form frees nothing.
   The temp size field at +0x08 is never read.

The routine's landing-pad entry at 0x5d51fdf jumps to the
cleanup block at 0x5d51e6e, which disposes the temp string
(std::string _M_dispose on the temp slot) and resumes unwinding;
the exception path is recorded, not modelled as a normal return.

NOT modelled: what the setup or virtual callees do with their
arguments, what the source fields, the nodes, or the sentinel
denote, or behaviour on dangling pointers. A null source, a
null head node, or a null link on a chain that has not yet
diverged raises, matching the binary's unconditional reads.
"""


def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

GATE_OFFSETS = (0x418, 0x420)
SETUP_FIELD_OFFSET = 0x330
HEAD_OFFSET = 0x318
NODE_NEXT_OFFSET = 0x48
VTABLE_SLOT_OFFSET = 0x118
SENTINEL_ADDRESS = 0x64ED1B8
MAX_NODES = 5
MASK64 = (1 << 64) - 1

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value




def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: attribute lookup also finds a str-subclass key
    # hash/eq-matching the field name (and a class attribute
    # spelling a deleted slot), so the model read a value nobody
    # stored under the documented name. A respelled or deleted
    # field refuses like every other malformed spelling; fields
    # on arms that never read them stay unread.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("missing field %r" % (name,))


class TempString:
    """A 32-byte string-shaped temp: pointer, capacity, inline flag."""

    def __init__(self, pointer, capacity, inline):
        _require_fields('MASK64', '_exact')
        self.pointer = pointer
        self.capacity = _exact(capacity, "capacity") & MASK64
        # The SSO disposal arm is a native pointer comparison
        # (temp pointer vs its own +0x10 slot): only an exact
        # bool spells it. A truthy 1/"false" previously claimed
        # inline form and skipped the heap delete entirely.
        if type(inline) is not bool:
            raise ValueError("inline must be an exact bool")
        self.inline = inline

    @property
    def slot_address(self):
        # The temp's own +0x10 slot address; only its identity
        # matters: inline means pointer == slot address.
        return "temp+0x10" if self.inline else "heap-buffer"


class Node:
    """One chain node: a vtable slot value and the next node."""

    def __init__(self, name, slot, next_node=None):
        self.name = name
        self.slot = slot
        self.next_node = next_node


def chain_walk(dest, source, sentinel, setup1, setup2, virtual, events):
    """Run the pinned behaviour.

    dest: bytearray of at least 16 bytes (the destination struct).
    source: dict with "field_0x418", "field_0x420" (ints),
    "field_0x330" (opaque) and "head" (Node or None).
    sentinel: the sentinel slot value (qword at 0x64ed1b8).
    setup1: callable(source_plus_0x330, source) -> opaque value.
    setup2: callable(temp_slot, setup1_value) -> TempString.
    virtual: callable(dest, node, temp).
    events: list the model appends observable steps to, in order.

    Returns "returned" on every normal path; the event list and
    the destination bytes are what distinguish the paths.
    """
    _require_fields('MASK64', 'MAX_NODES', 'TempString', '_exact')
    if source is None:
        raise ValueError("null source pointer")
    if dest is None:
        raise ValueError("null destination pointer")
    # The zero path writes dest bytes 0-15 and appends to events
    # before anything else can fail, so refuse a dest/events shape
    # that cannot take those writes up front: a short bytearray
    # would be half-zeroed before IndexError, and a non-list events
    # would raise only after the destination was already zeroed.
    if type(dest) is not bytearray or len(dest) < 16:
        raise ValueError("dest must be a bytearray of at least 16 bytes")
    if type(events) is not list:
        raise ValueError("events must be a list")
    # The source is the documented 4-field shape: extra keys hid
    # beside it and a dict subclass spelled the gate fields, so
    # refuse before the zero path zeroes the destination or any
    # setup callee fires. Fields past the gate stay unread on the
    # zero path, so only undocumented keys refuse.
    if type(source) is not dict or any(
            type(key) is not str for key in source) or not (
            set(source) <= {"field_0x418", "field_0x420",
                            "field_0x330", "head"}):
        raise ValueError("source carries undocumented keys")
    # Missing documented fields crashed raw with KeyError (the
    # head only after both setup calls had already run). The
    # gate fields are required as they are read: field_0x420
    # stays unread when field_0x418 is nonzero.
    if "field_0x418" not in source:
        raise ValueError("source is missing field_0x418")
    gate_zero = _exact(source["field_0x418"], "field_0x418") & MASK64 == 0
    if gate_zero:
        if "field_0x420" not in source:
            raise ValueError("source is missing field_0x420")
        gate_zero = _exact(source["field_0x420"],
                           "field_0x420") & MASK64 == 0
    if gate_zero:
        for index in list(range(0, 6)) + list(range(8, 16)):
            dest[index] = 0
        events.append("zero path: destination bytes 0-5, 8-15 zeroed")
        return "returned"
    # Past the gate the setup and virtual callees are all reached,
    # so refuse a non-callable one before setup1 runs instead of
    # discovering it after the setup calls and temp disposal.
    for callee, name in ((setup1, "setup1"), (setup2, "setup2"),
                         (virtual, "virtual")):
        if not callable(callee):
            raise ValueError("%s must be callable" % name)
    for field in ("field_0x330", "head"):
        if field not in source:
            raise ValueError("source is missing %s" % field)
    value = setup1(source["field_0x330"], source)
    events.append("setup1 called (0x60a1500)")
    temp = setup2("temp-slot", value)
    events.append("setup2 called (0x603d410)")
    # setup2 fills the documented TempString: a duck-typed or
    # subclass temp (or one mutated after construction) could
    # spell inline/capacity inexactly and steer the SSO delete
    # decision, so refuse it before the walk/virtual call.
    if type(temp) is not TempString \
            or type(_field(temp, "inline")) is not bool:
        raise ValueError("setup2 must return an exact TempString")
    _exact(_field(temp, "capacity"), "capacity")

    def dispose_temp():
        if not _field(temp, "inline"):
            events.append("delete temp pointer size %d"
                          % (((_exact(_field(temp, "capacity"), "capacity")
                               & MASK64) + 1) & MASK64))
        else:
            events.append("temp inline: no free")

    node = source["head"]
    previous_slot = _exact(sentinel, "sentinel slot") & MASK64
    for index in range(MAX_NODES):
        if node is None:
            raise ValueError("null chain node at position %d" % index)
        if type(node) is not Node:
            raise ValueError("chain node must be an exact Node")
        slot = _exact(_field(node, "slot"), "vtable slot") & MASK64
        if index < MAX_NODES - 1 and slot == previous_slot:
            previous_slot = slot
            node = _field(node, "next_node")
            continue
        try:
            virtual(dest, node, temp)
        except BaseException:
            # The landing pad at 0x5d51fdf disposes the temp string
            # and resumes unwinding; the model must not leak it just
            # because the virtual call threw instead of returning.
            dispose_temp()
            raise
        events.append("virtual called on node %s (vtable slot 0x118)"
                      % _field(node, "name"))
        break
    dispose_temp()
    return "returned"
