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
    return _exact(value, name) & MASK


def _qword_value(value, name):
    # Arithmetic operands are stored/produced qwords, not cmp operands:
    # a negative or over-width spelling has no native qword identity
    # and must not alias one through the wrapping arithmetic below.
    value = _exact(value, name)
    if not 0 <= value <= MASK:
        raise ValueError("%s must be a qword" % name)
    return value


def _phase_b(counter, ops, slot_c8, waiter_byte):
    """Run phase B; return (counter, exit, ops)."""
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
        adjusted = (_qword_value(producer_value, "producer_value")
                    - _qword_value(sub38, "sub38")) & MASK
        ops.append(("producer_null_path", adjusted, "computed_unconsumed"))
        return _phase_b(None, ops, slot_c8, waiter_byte)
    # Phase A.
    flag20 = _byte(flag20, "flag20")
    if _qword(slot98, "slot98") == KNOWN_PRODUCER:
        ops.append(("producer", "delegate"))
    else:
        ops.append(("producer", "direct"))
    result = _qword_value(producer_value, "producer_value")
    if flag20 == 0:
        flag21 = _byte(flag21, "flag21")
        result += _qword_value(counter, "counter")
    counter = (result - _qword_value(sub38, "sub38")) & MASK
    flag22 = _byte(flag22, "flag22")
    if flag20 != 0:
        flag21 = _byte(flag21, "flag21")
    # The stores at 0x5d50089 and 0x5d50101 both precede the optional
    # second store at 0x5d50092, including when sub28 is zero.
    ops.append(("store", counter))
    if flag22:
        counter = (counter - _qword_value(sub28, "sub28")) & MASK
        ops.append(("store", counter))
    if flag21 == 0:
        return counter, "return", ops
    return _phase_b(counter, ops, slot_c8, waiter_byte)
