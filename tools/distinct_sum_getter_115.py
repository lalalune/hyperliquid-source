"""Python model of node #115's distinct-sum getter 0x5eeb630, its
forwarding stub 0x5d8c9b0, and the distinct-key sum 0x5f91010.

Implements the semantics pinned by
research/work-items/RE-001-distinct-sum-getter-115. The getter takes
(outer, out): it loads the member at [outer + 0x788], calls the stub
with it, stores the stub's return to *out, and returns 1
unconditionally. The stub loads the aggregate object at
[member + 0x28] and tail-jumps to the distinct sum, so the sum's
return passes through unchanged. The distinct sum walks the +0x1028
cycle starting at [obj + 0x1028] and stopping when it returns to obj
(the head object itself is never summed; a self-loop returns 0).
For each cycle node it reads a signed 32-bit group count at
[node + 0x50]; count <= 0 skips that node. Otherwise it walks the
first count 24-byte groups at [node + 0xad8]; for every pointer p in
a group's [begin, end) range it reads the element at *p, takes the
key at [element + 0x08], and, only when that key has not been seen
before, adds the qword at [element + 0x10] to a 64-bit wrapping
total. A duplicate key contributes nothing.

State shapes (all plain dicts, no binary layout):

- A cycle node is ``{"count": int, "groups": [[...], ...]}`` where
  each group is a list of ``(key, value)`` pairs in range order,
  key mirroring [element + 0x08] and value mirroring
  [element + 0x10]. Valid inputs have len(groups) == count when
  count > 0; the model iterates the first count groups.
- A distinct-sum head object is ``{"chain": [node, ...]}`` listing
  the cycle nodes in walk order, head excluded, mirroring the
  +0x1028 links. An empty chain mirrors a self-loop.
- An outer object is ``{"field788": member}`` mirroring the qword
  at outer + 0x788, and a member object is ``{"field28": head}``
  mirroring the qword at member + 0x28. ``out`` is modelled as a
  one-element list, mirroring the rsi pointer the getter stores to.

Model-side notes (not binary behavior, stated explicitly): the
binary has no null checks and would fault on a dangling pointer;
a missing field raises KeyError, mirroring a fault. The binary
tests membership two ways -- a linear scan of stored entries when
its set's +0x18 field is 0, and a bucketed lookup otherwise -- but
both compare the candidate key against a stored +8 field and skip
on equality, so the observable result is the seen-key sum the
model computes directly. The set-node layout and the insert callee
0x5f90bb0 are left by contract (see the packet README); the local
set is destroyed before the function returns, so its bucket
mechanics are unobservable. A chain that never returns to its head
loops forever in the binary; the model takes the cycle as a
finished list, so it cannot express that case. The total wraps at
64 bits, as the binary's addq does; tests stay inside the range
where wrapping is invisible except for one explicit wrap test.
"""

MASK64 = (1 << 64) - 1


def _exact_int(value, what):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % what)
    return value


def _exact_dict(value, what):
    # The head, node, member and outer records are the plain
    # dicts of the documented state shapes. A list record
    # crashes raw on its first field read, an object spelling
    # the fields with __getitem__ is walked as a record it is
    # not, and a dict subclass spells its reads; a missing
    # field keeps its KeyError, mirroring a fault on a record
    # the model was not handed.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % what)
    return value


def _exact_list(value, what):
    # The chain, the group table and each group are the
    # documented lists. A dict group iterates its keys as
    # (key, value) pairs, a dict or string chain walks keys or
    # characters into the node read, and a dict group table
    # crashes raw on the count slice.
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % what)
    return value


def _s32(value):
    """Read a value as the signed 32-bit field the binary loads."""
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value

def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript would read the field from a key that is not the
    # field name. Only an exact str key spells the field; a missing
    # one keeps KeyError, and fields on unread arms stay unread.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def distinct_sum(head):
    """Distinct-key sum 0x5f91010: first-occurrence sum over a cycle.

    Returns 0 for an empty chain (a self-loop). Otherwise sums, for
    each cycle node in order and each of its first count groups,
    the + 0x10 value of every element whose + 0x08 key has not been
    seen before, wrapping at 64 bits.
    """
    seen = set()
    total = 0
    for node in _exact_list(_field(_exact_dict(head, "head"), "chain"), "chain"):
        _exact_dict(node, "node")
        # The count is the signed 32-bit field at node + 0x50
        # (mov 0x50(%r14),%edx; test %edx,%edx; jle at
        # 0x5f91092, loop bound cmp %r12d,%edx at 0x5f9110b), so
        # it is read at that width: 0x80000000 is negative and
        # skips the node, and 2**32 + 1 counts one group.
        count = _s32(_exact_int(_field(node, "count"), "group count"))
        if count <= 0:
            continue
        # The group table is read only on the count > 0 arm: a
        # skipped node's groups stay unread, as do the groups
        # past the count slice below.
        groups = _exact_list(_field(node, "groups"), "groups")
        if count > len(groups):
            # The native loop reads the first count groups; a model
            # that supplies fewer is missing required values, so it
            # must not silently return the prefix sum (the sibling
            # aggregate-sum model guards the same way).
            raise ValueError("fewer groups than count")
        for group in groups[:count]:
            _exact_list(group, "group")
            for pair in group:
                # An element is the documented (key, value)
                # pair: a list pair is walked as the tuple it
                # is not, and a string pair unpacks its
                # characters into the key read. The pair shape
                # is checked before the key, but the value
                # itself stays unread for a duplicate key.
                if type(pair) is not tuple or len(pair) != 2:
                    raise ValueError("element must be an exact (key, value) pair")
                key, value = pair
                # The key is the qword at element + 0x08, compared
                # at full 64-bit width (cmp 0x8(%rax),%rcx at
                # 0x5f910f4), so keys differing only above bit 63
                # or by sign representation are the same key.
                key = _exact_int(key, "element key") & MASK64
                if key in seen:
                    continue
                seen.add(key)
                total = (total + _exact_int(value, "element value")) & MASK64
    return total


def forwarding_stub(member):
    """Forwarding stub 0x5d8c9b0: tail-jump to the distinct sum.

    Loads the distinct-sum head object at [member + 0x28] and
    returns the distinct sum's result unchanged.
    """
    return distinct_sum(_field(_exact_dict(member, "member"), "field28"))


def distinct_sum_getter(outer, out):
    """Getter 0x5eeb630: *out = distinct sum, return 1.

    Loads the member at [outer + 0x788], forwards it through the
    stub to the distinct sum, stores the result to out[0], and
    returns 1 unconditionally. There is no null check anywhere in
    this behavior; a missing field raises KeyError, mirroring a
    fault. The store target is the documented one-element list:
    any other shape is refused before the sum runs, so a dict
    cannot silently take the store at key 0.
    """
    # Validate the store target before anything else: ``out`` is
    # the documented one-element list, not any object accepting
    # [0] = x (a dict would silently take the store at key 0 and
    # the getter would still return 1, and an empty list would
    # only fail after the sum had run) -- the sibling group-sum
    # getter at 0x5eeb670 refuses exactly this aliasing.
    if type(out) is not list:
        raise ValueError("out must be an exact list")
    if len(out) != 1:
        raise ValueError("out must be a one-element list")
    member = _field(_exact_dict(outer, "outer"), "field788")
    # out is a separate store target: spelling it as the
    # chain (or a group table/group) the sum walks overwrote
    # the node record with the sum, destroying the input
    # structure for any re-read. Refuse that identity before
    # the sum runs; malformed shapes keep their own refusals.
    _lists = []
    if type(member) is dict:
        _head = member.get("field28")
        if type(_head) is dict and type(_head.get("chain")) is list:
            _lists.append(_head["chain"])
            for _node in _head["chain"]:
                if type(_node) is dict and \
                        type(_node.get("groups")) is list:
                    _lists.append(_node["groups"])
                    _lists.extend(
                        _group for _group in _node["groups"]
                        if type(_group) is list)
    if any(out is _lst for _lst in _lists):
        raise ValueError("out aliases the summed chain")
    out[0] = forwarding_stub(member)
    return 1
