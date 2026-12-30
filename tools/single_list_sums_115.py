"""Node #115 single-list field sums (RE-001).

Models two whole 48-byte windows plus their three whole getters, all
extracted from the digest-verified node #115 binary (see
research/work-items/RE-001-single-list-sums-115/).

List layout, identical in both windows (read literally from the
excerpts):
  * the header's first-node pointer lives at header + 0x00;
  * each node links to the next node at node + 0x00;
  * each node's payload pointer lives at node + 0x10;
  * the walk ends when a next pointer equals the header itself;
  * an empty list (first node == header) sums to 0.
  * window A (0x5f13060) adds the qword at payload + 0xa70;
  * window B (0x5f13100) adds the qword at payload + 0xa78.
All addition is 64-bit wrapping arithmetic, as in the binary.

The getters take an outer object whose + 0x788 slot holds an inner
object; the inner object's + 0x8f8 slot holds the list header and its
+ 0x8e8 slot holds a record. Getter A (0x5eeb510) stores window A's
sum, getter B (0x5eeb540) stores window B's sum, and both return 1.

The composite getter (0x5eeb570) stores one value and returns 1:
  base = record + 0xa70 + A(list) + G(inner + 0x30 + 0x40)
  doubled = 2 * (B(list) + record + 0xa78)   (64-bit wrapping)
  result = base - doubled  if doubled < base (unsigned, wrapped
  values compared) else 0.
G is the callee at 0x5f6ad70, modelled by contract only: it is called
exactly once, with the single argument above, and its return value is
added into the base. Its internals were not read, so no claim is made
about them. A caller supplies it (a test stub, for example).

A chain that never reaches the header never terminates in the binary;
the model raises ValueError instead of looping forever. That bound is
a model safety guard, not binary behaviour.
"""

MASK64 = (1 << 64) - 1


def _exact_qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value & MASK64


_MISSING = object()


def _attr(record, name, owner):
    # A modelled record whose slot was deleted after
    # construction crashes the walks with a raw AttributeError;
    # refuse it like the other malformed shapes. Only an exact
    # str key in the instance dict is the stored slot: getattr
    # also spelled a deleted slot through a class attribute,
    # and found a str-subclass dict key through hash equality,
    # so the walk summed a chain nobody stored.
    try:
        state = object.__getattribute__(record, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing slot %r" % (owner, name))


def _field(record, name, owner):
    # A payload/record dict missing the qword the walk sums
    # faults raw with KeyError; refuse it with the model's
    # ValueError instead. The field name is an exact str key:
    # a str-subclass key hash-equals it without being it, so a
    # plain lookup summed a qword stored under no such field.
    for key in record:
        if type(key) is str and key == name:
            return record[key]
    raise ValueError("%s is missing field %r" % (owner, name))


class Node:
    """One intrusive-list node: ``next`` node and a payload mapping."""

    def __init__(self, payload, nxt=None):
        self.payload = payload
        self.next = nxt


class Header:
    """A list header whose first-node pointer is the list itself."""

    def __init__(self):
        self.first = self  # empty list: first node == header


def link(header, nodes):
    """Chain ``nodes`` after ``header`` in order; terminates at header."""
    # Only the modelled header and nodes form the chain the windows
    # walk: any other object either crashes on the attribute writes
    # below or, when it happens to spell first/payload/next, is
    # chained and later summed as a list nobody modelled.
    if type(header) is not Header:
        raise ValueError("header is not an exact list header")
    if type(nodes) not in (list, tuple):
        raise ValueError("nodes must be a list or tuple of Node")
    for node in nodes:
        if type(node) is not Node:
            raise ValueError("nodes holds a node that is not an "
                             "exact list node")
    # The same node twice can never form a chain that reaches
    # the header (its next would point at itself); refuse before
    # mutating the header or any node.
    if len({id(node) for node in nodes}) != len(nodes):
        raise ValueError("nodes holds a duplicate list node")
    if not nodes:
        # An empty chain is the empty list (first node == header):
        # falling through set header.next and left header.first
        # pointing at the previously linked chain, so the windows
        # kept summing nodes a relink had removed.
        header.first = header
        return header
    prev = header
    for node in nodes:
        if prev is header:
            header.first = node
        else:
            prev.next = node
        prev = node
    prev.next = header
    return header


def _sum_field(header, field):
    # The header is the modelled list header and each node a
    # modelled list node holding a plain payload dict: any other
    # object either crashes on the attribute reads below with a
    # raw AttributeError/TypeError or, when it happens to spell
    # first/payload/next (or a dict subclass spells its reads), is
    # silently summed as a chain nobody modelled. Refuse inexactly
    # shaped inputs the same way malformed chains refuse.
    if type(header) is not Header:
        raise ValueError("header is not an exact list header")
    total = 0
    node = _attr(header, "first", "header")
    seen = set()
    while node is not header:
        if type(node) is not Node:
            raise ValueError("list chain holds a node that is not "
                             "an exact list node")
        if id(node) in seen:
            raise ValueError("non-terminating chain: node revisited")
        seen.add(id(node))
        payload = _attr(node, "payload", "node")
        if type(payload) is not dict:
            raise ValueError("node payload is not an exact dict")
        total = (total + _exact_qword(
            _field(payload, field, "payload"), field)) & MASK64
        node = _attr(node, "next", "node")
    return total


def sum_a70(header):
    """Window A (0x5f13060): sum of payload + 0xa70 over the list."""
    return _sum_field(header, "a70")


def sum_a78(header):
    """Window B (0x5f13100): sum of payload + 0xa78 over the list."""
    return _sum_field(header, "a78")


class Inner:
    """Inner object: + 0x8f8 list header, + 0x8e8 record, + 0x30 base."""

    def __init__(self, list_header, record, field30):
        self.list_header = list_header
        self.record = record  # mapping with "a70" and "a78" qwords
        self.field30 = field30


class Outer:
    """Outer object: + 0x788 slot holds the inner object."""

    def __init__(self, inner):
        self.inner = inner


def _inner(outer):
    # The getters load the inner object from the modelled outer's
    # + 0x788 slot: a non-Outer crashes on .inner, and an object
    # merely spelling inner (or an Inner spelling list_header) is
    # read as the modelled pair nobody built.
    if type(outer) is not Outer:
        raise ValueError("outer is not an exact outer object")
    inner = _attr(outer, "inner", "outer")
    if type(inner) is not Inner:
        raise ValueError("inner is not an exact inner object")
    return inner


def getter_a(outer):
    """Getter 0x5eeb510: (window A sum, 1)."""
    return sum_a70(_attr(_inner(outer), "list_header", "inner")), 1


def getter_b(outer):
    """Getter 0x5eeb540: (window B sum, 1)."""
    return sum_a78(_attr(_inner(outer), "list_header", "inner")), 1


def composite(outer, g_func):
    """Composite getter 0x5eeb570: (clamped remainder, 1).

    ``g_func`` stands in for the 0x5f6ad70 callee by contract.
    """
    inner = _inner(outer)
    # Validate the record/field30 qwords before calling G, so a
    # malformed operand refuses with no callee side effect. The
    # record is the plain dict at inner + 0x8e8: a list record
    # crashed on the reads below, and a dict subclass could spell
    # a different qword than the one stored.
    record = _attr(inner, "record", "inner")
    if type(record) is not dict:
        raise ValueError("record is not an exact dict")
    record_a70 = _exact_qword(_field(record, "a70", "record"),
                              "record a70")
    record_a78 = _exact_qword(_field(record, "a78", "record"),
                              "record a78")
    field30 = _exact_qword(_attr(inner, "field30", "inner"),
                           "field30")
    list_header = _attr(inner, "list_header", "inner")
    if not callable(g_func):
        raise ValueError("G callee is not callable")
    # Both window sums run before G is called as a preflight guard:
    # a payload malformed only for window B refuses with no callee
    # side effect, like the record operands above.
    sum_a = sum_a70(list_header)
    sum_a78(list_header)
    base = (record_a70 + sum_a
            + _exact_qword(g_func((field30 + 0x40) & MASK64),
                           "G result")) & MASK64
    # 0x5eeb5bb..0x5eeb5d7 reloads outer+0x788, inner+0x8e8,
    # record+0xa78, and inner+0x8f8 after G returns, then invokes
    # window B (0x5f13100) on the reloaded list header.
    post_inner = _inner(outer)
    post_record = _attr(post_inner, "record", "inner")
    if type(post_record) is not dict:
        raise ValueError("record is not an exact dict")
    post_record_a78 = _exact_qword(_field(post_record, "a78", "record"),
                                   "record a78")
    post_list_header = _attr(post_inner, "list_header", "inner")
    sum_b = sum_a78(post_list_header)
    doubled = (2 * ((sum_b + post_record_a78) & MASK64)) & MASK64
    if doubled < base:
        result = (base - doubled) & MASK64
    else:
        result = 0
    return result, 1
