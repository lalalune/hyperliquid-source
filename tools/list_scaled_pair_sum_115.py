"""Model of node #115 list scaled-pair sum 0x5f13090.

The window takes one list header (rdi) plus two arguments (rsi,
rdx) that it forwards unchanged to every per-element call. The
header's qword at + 0x00 is the first node; each node's qword at
+ 0x00 is the next node and its qword at + 0x10 is its payload.
The list ends when a node's next pointer equals the header
address itself, and an empty list is a header whose first node
already equals the header.

For each node the window calls 0x5f09a50 (the scaled pair total)
with (payload, rsi, rdx). That callee returns a pair: rax is the
scaled value and rdx is the clamped total. The window accumulates
both components separately across the whole list, in 64-bit
wrapping arithmetic, and returns (scaled sum, clamped sum). An
empty list returns (0, 0).

The per-element callee is taken by contract here: the caller
supplies a callable taking (payload, arg1, arg2) and returning a
(scaled, clamped) pair. What the list elements are and what the
pass-through arguments mean is not established by this window
alone and is recorded as an unknown in the work-item README; the
model forwards the arguments unchanged and requires a
header-terminated chain, since the window itself has no guard
against a missing terminator.
"""

MASK = (1 << 64) - 1

CALLEE = 0x5F09A50


def _exact_qword(value, name):
    # Do not render the refused value: a callee component whose
    # __repr__ raises would escape as that exception instead of
    # the ValueError every other malformed spelling refuses with.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % name)
    return value & MASK


def _field(obj, name, what):
    # A modelled field deleted after construction is a malformed
    # spelling like any other: refuse with ValueError instead of
    # crashing raw with AttributeError part-way through the walk,
    # after earlier elements already reached the callee.
    # Only an exact str key in the instance dict is the stored
    # field: membership plus subscript also found a
    # str-subclass key hash-equal to first/payload/next_node,
    # so the walk start, the payload fed to the callee, and
    # the chain step were read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r" % (what, name))


class ListNode:
    """One list node: payload at + 0x10, next pointer at + 0x00."""

    def __init__(self, payload, next_node=None):
        self.payload = payload
        self.next_node = next_node


class ListHeader:
    """The list header: its first-node slot is + 0x00.

    An empty list is a header whose first node is the header
    itself, exactly the window's empty test.
    """

    def __init__(self, first=None):
        self.first = self if first is None else first


def list_scaled_pair_sum(header, pair_total, arg1, arg2):
    """Walk the header-terminated list and sum both callee components.

    pair_total(payload, arg1, arg2) must return a (scaled,
    clamped) pair, the contract of 0x5f09a50. Returns
    (scaled_sum, clamped_sum) in 64-bit wrapping arithmetic.
    """
    # The header is the modelled list header and each node a
    # modelled list node: any other object either crashes on the
    # attribute reads below with a raw AttributeError or, when it
    # happens to spell first/payload/next_node, is silently summed
    # as a chain nobody modelled. Refuse inexactly shaped inputs
    # the same way malformed chains and callee results refuse.
    if type(header) is not ListHeader:
        raise ValueError("header is not an exact list header")
    scaled_sum = 0
    clamped_sum = 0
    node = _field(header, "first", "list header")
    # The window itself has no node-count cap: a header-terminated
    # chain of any length is walked in full. Refuse only a chain
    # that revisits a node (a cycle that never reaches the
    # header), detected by node identity rather than by counting
    # past an arbitrary cap that also rejects long valid chains.
    # A revisit is only a cycle when the node's next pointer is
    # the same spelling as on the earlier visit: the callee runs
    # between visits and may rewire next_node (the walk reloads
    # it after the call), so a node revisited with next rewired
    # to the header terminates natively instead of cycling.
    # Track (node, next) states, keeping both alive so ids are
    # not reused, and refuse only a repeated state.
    seen = set()
    _alive = []
    while node is not header:
        if node is None:
            raise ValueError("list chain does not terminate at the header")
        if type(node) is not ListNode:
            raise ValueError("list chain holds a node that is not an exact list node")
        _next_now = _field(node, "next_node", "list node")
        _state = (id(node), id(_next_now))
        if _state in seen:
            raise ValueError("list chain does not terminate at the header")
        seen.add(_state)
        _alive.append((node, _next_now))
        # Preflight both modelled fields before the callee runs so a
        # deleted/respelled field refuses before this element reaches
        # the callee, then reload node->next AFTER pair_total returns
        # to match 0x5f130ca (`call 5f09a50`) followed by 0x5f130cf
        # (`mov (%rbx),%rbx`).
        payload = _field(node, "payload", "list node")
        _field(node, "next_node", "list node")
        if not callable(pair_total):
            raise ValueError("callee is not callable")
        result = pair_total(payload, arg1, arg2)
        # The callee returns the (rax, rdx) register pair: unpacking
        # alone would silently sum a dict by its keys, a str by its
        # characters, or any two-element iterable, none of which is
        # the documented pair shape.
        if type(result) is not tuple or len(result) != 2:
            raise ValueError("callee must return an exact (scaled, clamped) tuple")
        scaled, clamped = result
        # Both callee components are qword registers.
        scaled_sum = (scaled_sum
                      + _exact_qword(scaled, "scaled")) & MASK
        clamped_sum = (clamped_sum
                       + _exact_qword(clamped, "clamped")) & MASK
        node = _field(node, "next_node", "list node")
    return (scaled_sum, clamped_sum)
