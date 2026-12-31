"""Python model of node #115 routine 0x5d50030 (RE-001 counter refresh).

The routine takes a state pointer in rdi and refreshes the counter slot
reached through state + 0x18, then optionally runs a waiter dispatch
(phase B). The producer (vtable slot 0x98) and the handler (vtable slot
0xc8) are virtual targets whose implementations are not pinned here,
so they enter the model as values: slot98 (compared against the known
producer 0x5d4d490), producer_value (the result of whichever producer
call runs), slot_c8 (compared against the known handler 0x5d48960) and
waiter_byte (the byte at waiter + 0x20).

State fields: counter (None for a null counter pointer, else the stored
qword), flag20 (accumulate 0 / replace nonzero), flag21 (run phase B),
flag22 (extra subtract), sub38, sub28. All arithmetic is 64-bit
wrapping. refresh returns (counter, exit, ops): counter is the stored
value after the run (None when the counter pointer is null), exit is
"return", "handler_call" or "tail_dispatch", and ops records the
observable steps in order.
"""
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



MASK = (1 << 64) - 1
KNOWN_PRODUCER = 0x5D4D490
KNOWN_HANDLER = 0x5D48960


def _exact(value, name):
    # Native byte/qword reads: refuse bool and int subclasses alike,
    # so a subclass cannot alias a selector flag, a vtable-slot
    # identity, or a stored qword through its own __and__/__eq__.
    if type(value) is not int:
        raise ValueError("%s must be an integer" % name)
    return value


def _byte(value, name):
    return _exact(value, name) & 0xFF


def _qword(value, name):
    value = _exact(value, name)
    # MASK is the routine's 64-bit wrap: a rebound or deleted
    # module constant is not that mask -- MASK=0 zeroed every
    # qword read (slot identities included) and the stored
    # counter, and a deleted constant crashed raw. Checked here,
    # on the qword reads that use it; arms that read no qword
    # (null counter, flag21 byte 0) stay unread.
    if type(globals().get("MASK")) is not int or \
            globals().get("MASK") != (1 << 64) - 1:
        raise ValueError("counter mask constant is not the 64-bit mask")
    return value & MASK


def _pinned_identity(name, expected):
    # The known producer/handler addresses are pinned identities:
    # rebound, the delegate/direct and known/direct-call arms
    # swap for the genuine slot values; deleted, the comparison
    # crashed raw. Checked only where the identity is compared.
    if type(_get_strict(globals(), name)) is not int or \
            _get_strict(globals(), name) != expected:
        raise ValueError("%s constant is not the pinned identity" % name)


def _phase_b(counter, ops, slot_c8, waiter_byte):
    """Run phase B; return (counter, exit, ops)."""
    _pinned_identity("KNOWN_HANDLER", 0x5D48960)
    if _qword(slot_c8, "slot_c8") != KNOWN_HANDLER:
        # Direct-call arm: the waiter byte is never read.
        ops.append(("handler", "direct_call"))
        return counter, "handler_call", ops
    # waiter_byte is the byte at waiter + 0x20, read only here.
    if _byte(waiter_byte, "waiter_byte") <= 2:
        return counter, "return", ops
    ops.append(("handler", "tail_dispatch"))
    return counter, "tail_dispatch", ops


def refresh(counter, flag20, flag21, flag22, sub38, sub28, producer_value,
            slot98=KNOWN_PRODUCER, slot_c8=KNOWN_HANDLER, waiter_byte=0):
    """Run the 0x5d50030 behaviour; return (counter, exit, ops)."""
    ops = []
    if counter is None:
        flag21 = _byte(flag21, "flag21")
        # Null-counter path: phase A skipped; slot 0x98 still called
        # when flag21 is set, but its adjusted result is unconsumed.
        if flag21 == 0:
            return None, "return", ops
        # 0x5d50121 saves the handler before the direct call through
        # +0x98 at 0x5d5012b. This arm never tests the producer identity.
        slot_c8 = _qword(slot_c8, "slot_c8")
        _qword(slot98, "slot98")
        adjusted = (_exact(producer_value, "producer_value")
                    - _exact(sub38, "sub38")) & MASK
        ops.append(("producer_null_path", adjusted, "computed_unconsumed"))
        return _phase_b(None, ops, slot_c8, waiter_byte)
    # Phase A.
    flag20 = _byte(flag20, "flag20")
    _pinned_identity("KNOWN_PRODUCER", 0x5D4D490)
    if _qword(slot98, "slot98") == KNOWN_PRODUCER:
        ops.append(("producer", "delegate"))
    else:
        ops.append(("producer", "direct"))
    result = _exact(producer_value, "producer_value")
    if flag20 == 0:
        flag21 = _byte(flag21, "flag21")
        result += _exact(counter, "counter")
    counter = (result - _exact(sub38, "sub38")) & MASK
    flag22 = _byte(flag22, "flag22")
    if flag20 != 0:
        flag21 = _byte(flag21, "flag21")
    # The stores at 0x5d50089 and 0x5d50101 both precede the optional
    # second store at 0x5d50092, including when sub28 is zero.
    ops.append(("store", counter))
    if flag22:
        counter = (counter - _exact(sub28, "sub28")) & MASK
        ops.append(("store", counter))
    if flag21 == 0:
        return counter, "return", ops
    return _phase_b(counter, ops, slot_c8, waiter_byte)
