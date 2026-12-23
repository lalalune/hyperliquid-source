"""Python model of node #115's chain-length getter 0x5eeb610, its
forwarding stub 0x5d8c9a0, and the chain-length counter 0x5f70180.

Implements the semantics pinned by
research/work-items/RE-001-chain-length-getter-115. The getter takes
(outer, out): it loads the member at [outer + 0x788], calls the stub
with it, stores the stub's return to *out, and returns 1
unconditionally. The stub loads the chain head at [member + 0x28]
and tail-jumps to the counter, so the counter's return passes
through unchanged. The counter walks the +0x1028 links from the
head until the walk returns to the head, counting the non-head
nodes in the cycle.

State shapes (all plain dicts, no binary layout):

- A chain is a dict mapping a node id to the id of its successor,
  mirroring [node + 0x1028]. The head's own entry is the first
  link the counter reads.
- An outer object is ``{"field788": member}`` mirroring the qword
  at outer + 0x788, and a member object is ``{"field28": head}``
  mirroring the qword at member + 0x28. ``out`` is modelled as a
  one-element list, mirroring the rsi pointer the getter stores to.

Model-side guards (not binary behavior, stated explicitly): the
binary has no null checks and would fault on a dangling pointer,
and a chain that never returns to its head would loop forever;
the model raises KeyError for a missing link (mirroring a fault
on an out-of-range read) and ValueError for a cycle that never
returns to head (mirroring the unbounded loop). A null head or a
null link the walk actually dereferences faults the same way,
even when a record is filed under the null address in the chain
map: only returning to the head ends the +0x1028 walk, so null
is not a terminator, and a null-address record the walk never
reaches stays unread. Pointer spellings
that would alias a distinct node in the chain map (floats and int
subclasses, which hash/compare equal to plain ints) and containers
aliasing the documented plain dict/list shapes are refused with
ValueError. Counts use plain
Python integers (the binary wraps at 64 bits; tests stay inside
the range where wrapping is invisible).
"""

import numbers

MASK64 = (1 << 64) - 1

def _pinned(name, expected):
    # MASK64 is the qword width of the head/link
    # pointer slots at +0x1028: rebound wider, a
    # spelling past 64 bits named a distinct node
    # instead of wrapping to the null qword; deleted,
    # the walk crashed raw with NameError.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)



def _ptr(value, name="pointer"):
    # Pointer slots are qwords: an integer spelling reads masked
    # (a wide zero is null); opaque tokens pass through unchanged.
    # A float, Decimal, Fraction, complex or int-subclass spelling
    # is neither: 1.0/Decimal(1)/Fraction(1)/1+0j hash and compare
    # equal to node 1, and Decimal(0)/Fraction(0)/0j compare equal
    # to the null qword yet are not None, so they would alias that
    # node (or walk a record filed under the null spelling)
    # instead of naming a distinct (missing) pointer.
    if type(value) is int:
        masked = value & MASK64
        return masked
    # Static refusals below: %r on the rejected spelling invoked
    # its __repr__ (or a contained element's), so a raising repr
    # replaced this ValueError with its own exception.
    if isinstance(value, numbers.Number):
        raise ValueError("%s is not a pointer value" % name)
    # Text tokens are exact text: a str/bytes subclass can lie
    # through __eq__/__ne__ that a distinct node equals the
    # head, ending the walk on a node it never returned to.
    if isinstance(value, (str, bytes)) and type(value) not in (str, bytes):
        raise ValueError("%s is not a pointer value" % name)
    # Unhashable containers are not pointer spellings either: a
    # list/dict/set/bytearray head or link reached _lookup and
    # crashed raw with TypeError on hash(node), instead of the
    # ValueError every other malformed spelling gets. Exact
    # text/integer and hashable opaque tokens are unaffected.
    if isinstance(value, (list, dict, set, bytearray)):
        raise ValueError("%s is not a pointer value" % name)
    return value


def _same_node(left, right):
    """Whether two pointer spellings name the same node.

    Exact integers and exact text compare by value (integers
    already masked to qword width); every other opaque token
    compares by identity, so a token whose __eq__ answers
    True to everything cannot spell a return to the head or
    a cycle the walk never made. Foreign equality methods
    are never invoked.
    """
    if left is right:
        return True
    return type(left) is type(right) \
        and type(left) in (int, str, bytes) and left == right


def _is_null(value):
    return value is None or (type(value) is int and value == 0)


def _exact_shape(value, kind, name):
    """Reject containers aliasing a documented plain shape."""
    if type(value) is not kind:
        raise ValueError("%s must be an exact %s" % (name, kind.__name__))
    return value


def _lookup(chain, node):
    """Resolve one node the walk actually reaches.

    Only the reached node's record is read: records the walk never
    reaches stay unread, so two unreachable spellings of one address
    (or a malformed unreachable key) cannot refuse a walk that
    returns to the head without touching them. Two spellings of the
    reached node itself still collide, as before.
    """
    # Ordinary dict lookup hashes before calling equality. Keep that
    # barrier for opaque tokens so an unrelated unreachable key's
    # equality method is never called. Normalized integer addresses
    # are the exception: a wide integer alias need not share the
    # masked node's hash.
    matches = []
    node_hash = hash(node)
    for key, value in chain.items():
        try:
            masked = _ptr(key, "node address")
        except ValueError:
            if hash(key) == node_hash and key == node:
                raise
            continue
        matched = _same_node(masked, node)
        if matched:
            matches.append(value)
    if len(matches) > 1:
        raise ValueError("node address keys collide at %r" % (node,))
    if not matches:
        raise KeyError(node)
    return matches[0]


def chain_length(head, chain):
    """Chain-length counter 0x5f70180: non-head nodes in the cycle.

    Returns 0 when the head points at itself, 1 for a two-node
    cycle, and so on. Raises ValueError when the walk cycles
    without ever returning to head (model-only guard; the binary
    would loop forever), and KeyError for a missing link.
    """
    _pinned('MASK64', (1 << 64) - 1)
    _exact_shape(chain, dict, "node address")
    head = _ptr(head, "head")
    # The counter's first read is [head + 0x1028] with no null
    # check: a null head faults instead of reading a record filed
    # under the null address.
    if _is_null(head):
        raise KeyError("null head dereferenced at +0x1028")
    count = 0
    node = _ptr(_lookup(chain, head), "link")
    seen = []
    while not _same_node(node, head):
        # Likewise each step reads [node + 0x1028] unguarded: a
        # null link faults instead of following into the record
        # filed under the null address.
        if _is_null(node):
            raise KeyError("null link dereferenced at +0x1028")
        if any(_same_node(node, prior) for prior in seen):
            raise ValueError("chain never returns to head")
        seen.append(node)
        node = _ptr(_lookup(chain, node), "link")
        count += 1
    return count


def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript would load the member/head from a field stored
    # under a key that is not the field name. Only an exact str key
    # spells the field; a missing one keeps its KeyError.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def forwarding_stub(member, chain):
    """Forwarding stub 0x5d8c9a0: tail-jump to the counter.

    Loads the chain head at [member + 0x28] and returns the
    counter's result unchanged.
    """
    _pinned('MASK64', (1 << 64) - 1)
    _exact_shape(member, dict, "member object")
    return chain_length(_field(member, "field28"), chain)


def chain_length_getter(outer, out, chain):
    """Getter 0x5eeb610: *out = chain length, return 1.

    Loads the member at [outer + 0x788], forwards it through the
    stub to the counter, stores the result to out[0], and returns
    1 unconditionally. There is no null check anywhere in this
    behavior; a missing field raises KeyError, mirroring a fault.
    """
    _pinned('MASK64', (1 << 64) - 1)
    _exact_shape(outer, dict, "outer object")
    member = _field(outer, "field788")
    result = forwarding_stub(member, chain)
    # Validate the store target before mutating it: ``out`` is the
    # documented one-element list, not any object accepting [0] = x
    # (a dict would silently take the store at key 0).
    _exact_shape(out, list, "out")
    if len(out) != 1:
        raise ValueError("out must be a one-element list")
    out[0] = result
    return 1
