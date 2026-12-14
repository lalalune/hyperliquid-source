#!/usr/bin/env python3
"""Model of node #115 routine 0x5d4dc00: chain reset and dispatch.

The routine tears down a chain held by its fourth argument, resets
that struct, calls the second argument's vtable slot 0x30, and
dispatches through callee 0x5eeea60, with an acquire/release pair
around the dispatch only when the lookup result's first byte is
zero. Callees are injectable so the model can be tested without
the target binary; only argument lists and call order are pinned.

Fourth-struct reset, exactly as in the binary: +0x10 = 0,
+0x18 = the address of the struct's own +0x08 field, +0x20 = that
same address, +0x28 = 0. The sentinel "struct+0x08" stands for
that address in the model.
"""

INLINE = "struct+0x08"
MASK64 = (1 << 64) - 1


class ModelError(ValueError):
    """Raised on null or malformed model inputs (stated openly)."""



def _exact(value, name, mask):
    # Read a native field exactly: bool/float spellings never alias.
    if type(value) is not int:
        raise ModelError("%s must be an exact integer" % name)
    return value & mask


def _inline_flag(value):
    # The SSO pointer-equality outcome: a bool or an exact byte.
    if type(value) is bool:
        return value
    return _exact(value, "inline flag", 0xFF) != 0


class ChainString:
    """One SSO string: pointer field plus capacity-or-inline-buffer.

    ``inline`` is True when the pointer field equals the address of
    the string's own +0x10-equivalent field, i.e. the string lives
    inline and frees nothing.
    """

    def __init__(self, pointer, capacity, inline):
        self.pointer = pointer
        self.capacity = capacity
        self.inline = inline

    def dispose(self, trace):
        if type(self) is not ChainString:
            raise ValueError("string must be an exact ChainString")
        if type(trace) is not list:
            raise ModelError("trace must be an exact list")
        if _inline_flag(self.inline):
            return
        capacity = _exact(self.capacity, "string capacity", MASK64)
        trace.append(("delete", self.pointer, (capacity + 1) & MASK64))


class ChainNode:
    """One chain node: next pointer, dispose argument, two strings."""

    def __init__(self, next_node, field18, string40, string20):
        self.next_node = next_node
        self.field18 = field18
        self.string40 = string40
        self.string20 = string20


class FourthStruct:
    """The fourth argument: chain head at +0x10 plus reset fields."""

    def __init__(self, head):
        self.head = head
        self.field10 = None
        self.field18 = None
        self.field20 = None
        self.field28 = None


class LookupResult:
    """The 0x5eee790 return value: first byte plus +0x28 qword."""

    def __init__(self, first_byte, field28):
        self.first_byte = first_byte
        self.field28 = field28


class ProduceResult:
    """The vtable slot 0x30 return value: only +0x8d8 is read."""

    def __init__(self, field8d8):
        self.field8d8 = field8d8


def run(first_object, second_object, third_value, fourth_struct,
        lookup, dispose, produce, acquire, dispatch, release):
    """Run the modelled routine. Returns (return_value, trace).

    ``lookup`` takes the third value; ``dispose`` takes a node's
    +0x18 field; ``produce`` takes the second object; ``acquire``
    and ``release`` take the saved first object + 0x700 (the model
    forms that address from the integer ``first_object`` base);
    ``dispatch`` takes (produce +0x8d8, lookup result, third
    value, fourth struct). The trace records every modelled call
    in order. None is the model's null object. The first object must
    be an integer base. This input check is a harness precondition.
    Integer return values on the acquired path model the bits in EAX.
    """
    if fourth_struct is None or second_object is None:
        raise ModelError("null struct or second object")
    if type(fourth_struct) is not FourthStruct:
        raise ModelError("fourth struct must be an exact FourthStruct")
    if not callable(lookup) or not callable(produce):
        raise ModelError("lookup and produce must be callable")
    first_object = _exact(first_object, "first object", MASK64)
    # Validate the chain's string capacities before lookup/dispose so
    # a malformed spelling is refused with no callee run and no node
    # torn down; inline strings never read their capacity slot.
    seen = set()
    node = fourth_struct.head
    while node is not None:
        if type(node) is not ChainNode:
            raise ModelError("chain nodes must be exact ChainNodes")
        if id(node) in seen:
            raise ModelError("cycle in chain")
        seen.add(id(node))
        for string in (node.string40, node.string20):
            if type(string) is not ChainString:
                raise ModelError("chain strings must be exact ChainStrings")
            if not _inline_flag(string.inline):
                _exact(string.capacity, "string capacity", MASK64)
        node = node.next_node
    if seen and not callable(dispose):
        raise ModelError("dispose must be callable")
    trace = []
    lookup_result = lookup(third_value)
    trace.append(("lookup", third_value))
    if lookup_result is not None:
        if type(lookup_result) is not LookupResult:
            raise ModelError("lookup result must be an exact LookupResult")
        if _exact(lookup_result.field28, "field28", MASK64) != 0:
            if not callable(dispatch):
                raise ModelError("dispatch must be callable")
            if _exact(lookup_result.first_byte, "first byte", 0xFF) == 0 and (
                    not callable(acquire) or not callable(release)):
                raise ModelError("acquire and release must be callable")

    node = fourth_struct.head
    while node is not None:
        argument = node.field18
        dispose(argument)
        trace.append(("dispose", argument))
        # 0x5d4dc45 reads the link after dispose, before either delete.
        next_node = node.next_node
        node.string40.dispose(trace)
        node.string20.dispose(trace)
        trace.append(("delete-node", node, 0x60))
        node = next_node

    fourth_struct.head = None  # the same +0x10 slot used to start the walk
    fourth_struct.field10 = 0
    fourth_struct.field18 = INLINE
    fourth_struct.field20 = INLINE
    fourth_struct.field28 = 0
    trace.append(("reset", fourth_struct))

    produced = produce(second_object)
    trace.append(("produce", second_object))
    if lookup_result is not None and _exact(
            lookup_result.field28, "field28", MASK64) != 0 and type(
            produced) is not ProduceResult:
        raise ModelError("produce result must be an exact ProduceResult")

    if lookup_result is None:
        return 0, trace
    if _exact(lookup_result.field28, "field28", MASK64) == 0:
        return 0, trace
    if _exact(lookup_result.first_byte, "first byte", 0xFF) == 0:
        acquire_arg = (first_object + 0x700) & MASK64
        acquire(acquire_arg)
        trace.append(("acquire", acquire_arg))
        value = dispatch(produced.field8d8, lookup_result,
                         third_value, fourth_struct)
        trace.append(("dispatch", produced.field8d8, lookup_result,
                      third_value, fourth_struct))
        release(acquire_arg)
        trace.append(("release", acquire_arg))
        # MOV EAX,EBX before release, then MOV EBX,EAX (AT&T order).
        return _exact(value, "dispatch return", 0xFFFFFFFF), trace
    value = dispatch(produced.field8d8, lookup_result,
                     third_value, fourth_struct)
    trace.append(("dispatch", produced.field8d8, lookup_result,
                  third_value, fourth_struct))
    return value, trace
