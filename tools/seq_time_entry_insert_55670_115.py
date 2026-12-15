"""Python model of the RE-001 sequence-number time-entry insert 0x5d55670
(node #115).

Models only the established semantics from
research/work-items/RE-001-seq-time-entry-insert-55670-115/:
the routine walks the +0x20 chain from the holder's +0x540 field,
comparing each node's +0xc0 slot to the running expected value (first
the relocated global 0x5d4b100, then the previous node's slot), and
calls the first slot that differs -- or node 4's slot when nodes 0..3
all match. The chosen producer receives the out pair, the node, and
the address of the shared length slot (initialized to 0); afterwards
the heap pointer at out+0x08 is freed with delete[] when non-null.
The resolver then picks r13: when [[H]+0x320] differs from 0x5d48710
it is the return of calling that slot with the holder, otherwise it
is [[H+0x68]+0x108]. Under the lock pair (0x606ca40 acquire /
0x60d52f0 release on H+0x700, call-shape only) the consumer
0x5f391b0(H+0x18c8, r13, L) runs; a zero low return byte triggers
the log call 0x5fcf060 with the db_impl.cc file string and the
sequence-number failure format string. The landing pad (0x5d55644)
releases the lock and resumes unwinding when the consumer raises.
"""

EXPECTED_SLOT = 0x5D4B100
RESOLVER_SLOT = 0x5D48710
LOG_FILE = "db/db_impl/db_impl.cc"
LOG_FORMAT = "[%s:5963] Failed to insert sequence number to time entry: %lu -> %lu"


class Node:
    """One chain node: a +0xc0 slot value and a +0x20 next link."""

    def __init__(self, slot, next_node=None):
        self.slot = slot
        self.next_node = next_node


class Holder:
    """The holder H, reduced to the fields this routine reads."""

    def __init__(self, chain_head, inner_slot, fallback_value,
                 resolver_value=None, component="component"):
        self.chain_head = chain_head
        self.inner_slot = inner_slot
        self.fallback_value = fallback_value
        self.resolver_value = resolver_value
        self.component = component


def _qword(value):
    if type(value) is not int:
        raise ValueError("expected a qword integer")
    return value & ((1 << 64) - 1)


def _exact_holder(holder):
    # The holder is the routine's H record: a subclass answering
    # chain_head/inner_slot/fallback_value/component for itself is
    # not the record whose fields the walk and resolver read.
    if type(holder) is not Holder:
        raise ValueError("holder must be an exact Holder")
    return holder


def _exact_events(events):
    # The event list is the model's observable trace: a subclass
    # whose append drops entries (the log call, say) would report
    # a run that never happened.
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    return events


def _chain(node):
    while node is not None:
        yield node
        node = node.next_node


def _select(nodes):
    expected = EXPECTED_SLOT
    for index, node in enumerate(nodes):
        slot = _qword(node.slot)
        # 0x5d556f4 compares slot 3. Only its equality edge loads
        # the last link at 0x5d556fd and calls slot 4 directly.
        if index == 4 or slot != expected:
            return index, slot, node
        expected = slot
    raise ValueError("chain ended before the required producer")


def resolve_producer(nodes):
    """Return (index, slot) without advancing beyond the selected node."""
    index, slot, _ = _select(nodes)
    return index, slot


def resolve_value(holder, resolver, events):
    """Return r13 per the resolver phase of the routine."""
    _exact_holder(holder)
    _exact_events(events)
    slot = _qword(holder.inner_slot)
    if slot != RESOLVER_SLOT:
        events.append(("resolver_call", slot))
        return _qword(resolver(holder))
    return _qword(holder.fallback_value)


def insert(holder, producer, resolver, consumer, events):
    """Run the routine's observable behaviour; return the consumer byte.

    producer(node) returns (heap_token_or_None, length): the heap
    token is freed (delete[]) and the length is the shared slot value
    passed to the consumer and the log. consumer(target, r13, length)
    returns the consumer's eax; only its low byte is tested
    (test %bpl,%bpl at 0x5d55775). The model returns the byte for
    observation. The native routine discards it. The target argument
    is the abstract H+0x18c8 value, passed through as "H+0x18c8".
    """
    _exact_holder(holder)
    _exact_events(events)
    index, _, node = _select(_chain(holder.chain_head))
    events.append(("producer", index))
    heap, length = producer(node)
    # Validate the shared length qword before the free/resolver
    # steps, so a refused spelling leaves both unrun.
    length = _qword(length)
    # Opaque non-integer tokens also represent non-null test allocations.
    if isinstance(heap, int):
        heap = _qword(heap) or None
    if heap is not None:
        events.append(("free", heap))
    r13 = resolve_value(holder, resolver, events)
    events.append(("acquire",))
    try:
        result = consumer("H+0x18c8", r13, length)
    except Exception:
        events.append(("release_landing",))
        events.append(("resume",))
        raise
    events.append(("release",))
    # mov %eax,%ebp (0x5d5576b); test %bpl,%bpl (0x5d55775): only
    # the low byte decides the log, bits above it never reach it.
    if type(result) is not int:
        raise ValueError("consumer result must be an exact integer")
    result &= 0xFF
    if result == 0:
        events.append(("log", LOG_FILE, LOG_FORMAT,
                       holder.component, r13, length))
    return result


def wrapper(box, producer, resolver, consumer, events):
    """The entry wrapper 0x5d55820: dereference twice, then run."""
    # The double dereference reads exactly [[holder]]: a string or
    # an over-long row is not that shape, and must be refused
    # before any producer/resolver/consumer call, not dereferenced
    # into a character or silently truncated to its first entry.
    if type(box) is not list or len(box) != 1 \
            or type(box[0]) is not list or len(box[0]) != 1:
        raise ValueError("box must be an exact [[holder]] list")
    holder = box[0][0]
    return insert(holder, producer, resolver, consumer, events)
