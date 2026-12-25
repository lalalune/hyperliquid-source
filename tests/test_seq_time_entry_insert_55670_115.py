"""Tests for tools/seq_time_entry_insert_55670_115.py.

Each test drives the model end to end (chain walk through producer,
resolver, locked consumer, and the conditional log) and checks the
observable event sequence, not only constants. Run directly: every
test_* function is invoked by the packet checker (pytest is not
installed on this VM).
"""

import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from seq_time_entry_insert_55670_115 import (  # noqa: E402
    EXPECTED_SLOT, LOG_FILE, LOG_FORMAT, Holder, Node, insert, wrapper,
)


def _chain(slots):
    nodes = [Node(s) for s in slots]
    for left, right in zip(nodes, nodes[1:]):
        left.next_node = right
    return nodes[0]


def _holder(slots, inner=0x5D48710, fallback=77):
    return Holder(_chain(slots), inner, fallback)


def _producer(heap="heap-token", length=42):
    def produce(node):
        return heap, length
    return produce


def _consumer(byte):
    def consume(target, r13, length):
        assert target == "H+0x18c8"
        return byte
    return consume


def test_chain_picks_first_differing_node():
    events = []
    insert(_holder([0x111, 0x222, 0x333, 0x444]),
           _producer(), lambda h: 9, _consumer(1), events)
    assert events[0] == ("producer", 0)


def test_short_chain_first_differing_node_needs_no_later_links():
    # The walk calls the first differing slot at once and never
    # reads later links, so a chain ending right after that node
    # still resolves: node 0 differs from the expected global, and
    # a two-node chain whose node 1 differs resolves at node 1.
    events = []
    insert(_holder([0x111]), _producer(), lambda h: 9,
           _consumer(1), events)
    assert events[0] == ("producer", 0)
    events = []
    insert(_holder([EXPECTED_SLOT, 0x222]), _producer(),
           lambda h: 9, _consumer(1), events)
    assert events[0] == ("producer", 1)


def test_chain_picks_second_node():
    events = []
    insert(_holder([EXPECTED_SLOT, 0x222, 0x333, 0x444]),
           _producer(), lambda h: 9, _consumer(1), events)
    assert events[0] == ("producer", 1)


def test_chain_picks_third_node():
    events = []
    insert(_holder([EXPECTED_SLOT, EXPECTED_SLOT, 0x333, 0x444]),
           _producer(), lambda h: 9, _consumer(1), events)
    assert events[0] == ("producer", 2)


def test_chain_falls_through_to_fourth_node():
    events = []
    insert(_holder([EXPECTED_SLOT, EXPECTED_SLOT, EXPECTED_SLOT, 0x444]),
           _producer(), lambda h: 9, _consumer(1), events)
    assert events[0] == ("producer", 3)


def test_resolver_uses_slot_call_when_inner_differs():
    seen = []
    events = []
    insert(_holder([0x111, 0, 0, 0], inner=0x999),
           _producer(), lambda h: seen.append("called") or 55,
           _consumer(1), events)
    assert seen == ["called"]
    assert ("resolver_call", 0x999) in events


def test_resolver_uses_fallback_field_when_inner_matches():
    got = []
    events = []
    insert(_holder([0x111, 0, 0, 0], inner=0x5D48710, fallback=77),
           _producer(), lambda h: 55,
           lambda t, r13, length: got.append(r13) or 1, events)
    assert got == [77]
    assert not any(e[0] == "resolver_call" for e in events)


def test_success_path_no_log_and_lock_order():
    events = []
    result = insert(_holder([0x111, 0, 0, 0]),
                    _producer(), lambda h: 9, _consumer(1), events)
    assert result == 1
    assert events == [("producer", 0), ("free", "heap-token"),
                      ("acquire",), ("release",)]


def test_failure_path_logs_with_exact_strings_and_args():
    events = []
    result = insert(_holder([0x111, 0, 0, 0], fallback=123),
                    _producer(length=7), lambda h: 9, _consumer(0),
                    events)
    assert result == 0
    assert events[-1] == ("log", LOG_FILE, LOG_FORMAT,
                          "component", 123, 7)
    assert LOG_FILE == "db/db_impl/db_impl.cc"
    assert LOG_FORMAT == ("[%s:5963] Failed to insert sequence number "
                          "to time entry: %lu -> %lu")


def test_producer_heap_freed_before_consumer():
    order = []
    events = []

    def produce(node):
        order.append("produce")
        return "tok", 3

    def consume(target, r13, length):
        order.append("consume")
        assert ("free", "tok") in events
        return 1

    insert(_holder([0x111, 0, 0, 0]), produce, lambda h: 9,
           consume, events)
    assert order == ["produce", "consume"]


def test_wrapper_double_deref():
    events = []
    holder = _holder([0x111, 0, 0, 0])
    result = wrapper([[holder]], _producer(), lambda h: 9,
                     _consumer(1), events)
    assert result == 1
    assert events[0] == ("producer", 0)


def test_exception_in_consumer_unlocks_and_resumes():
    events = []

    def consume(target, r13, length):
        raise RuntimeError("boom")

    try:
        insert(_holder([0x111, 0, 0, 0]), _producer(), lambda h: 9,
               consume, events)
    except RuntimeError:
        pass
    else:
        raise AssertionError("exception did not propagate")
    assert events[-2:] == [("release_landing",), ("resume",)]
    assert ("release",) not in events


def test_consumer_return_read_at_low_byte_width():
    # mov %eax,%ebp at 0x5d5576b, test %bpl,%bpl at 0x5d55775:
    # a return of 0x100 has a zero low byte, so the failure log
    # runs and the modelled byte is 0; 0x101 is a success byte 1.
    for raw, byte, logs in ((0x100, 0, True), (0x101, 1, False),
                            (-256, 0, True), (255, 255, False)):
        events = []
        result = insert(_holder([0x111, 0, 0, 0]),
                        _producer(), lambda h: 9, _consumer(raw), events)
        assert result == byte, (raw, result)
        assert any(e[0] == "log" for e in events) == logs, (raw, events)


def test_fifth_node_after_four_matches():
    for final in (0x555, EXPECTED_SLOT):
        h = _holder([EXPECTED_SLOT] * 4 + [final])
        chosen = []
        events = []
        insert(h, lambda n: (chosen.append(n), 42), None, _consumer(1), events)
        assert events[0] == ("producer", 4)
        assert chosen == [h.chain_head.next_node.next_node.next_node.next_node]


def test_matching_prefix_cannot_select_a_missing_node():
    for size in range(5):
        h = Holder(_chain([EXPECTED_SLOT] * size) if size else None, 0x5D48710, 0)
        events = []
        try:
            insert(h, _producer(), None, _consumer(1), events)
        except ValueError:
            assert events == []
        else:
            raise AssertionError("accepted matching prefix of length %d" % size)


def test_slot_loads_stop_at_selected_node():
    # Nodes must be exact, so loads are traced at the field reader.
    read_field = insert.__globals__["_field"]

    def traced_field(obj, name):
        if type(obj) is Node:
            trace.append((name, nodes.index(obj)))
        return read_field(obj, name)

    for depth in range(5):
        trace = []
        events = []
        nodes = [Node(EXPECTED_SLOT) for _ in range(depth)] + [Node(0x777)]
        for left, right in zip(nodes, nodes[1:]):
            left.next_node = right
        with mock.patch.dict(insert.__globals__, {"_field": traced_field}):
            insert(Holder(nodes[0], 0x5D48710, 0), _producer(), None, _consumer(1), events)
        assert events[0] == ("producer", depth)
        assert trace == [(op, i) for i in range(depth) for op in ("slot", "next_node")] + [
            ("slot", depth)
        ]


def test_live_slot_width_and_consumer_qwords():
    from seq_time_entry_insert_55670_115 import resolve_producer
    wrap = 1 << 64
    nodes = [Node(EXPECTED_SLOT + wrap) for _ in range(4)] + [Node(wrap + 9)]
    assert resolve_producer(iter(nodes)) == (4, 9)
    h = _holder([n.slot for n in nodes], inner=0x5D48710 - wrap, fallback=-1)
    values = []
    events = []
    insert(h, _producer(heap=wrap, length=wrap + 1), None,
           lambda t, r, n: values.append((r, n)) or 0, events)
    assert values == [(wrap - 1, 1)]
    assert events[0] == ("producer", 4)
    assert events[1] == ("acquire",)
    assert events[-1][-2:] == (wrap - 1, 1)
    events = []
    insert(_holder([9], inner=wrap + 7), _producer(heap=-1), lambda h: -2,
           _consumer(0), events)
    assert events[1:3] == [("free", wrap - 1), ("resolver_call", 7)]
    assert events[-1][-2:] == (wrap - 2, 42)


def test_pre_lock_exceptions_do_not_release():
    def panic(arg):
        raise RuntimeError("before lock")

    for producer, expected in [(panic, [("producer", 0)]),
                               (_producer(None), [("producer", 0), ("resolver_call", 7)])]:
        events = []
        try:
            insert(_holder([9], inner=7), producer, panic, _consumer(0), events)
        except RuntimeError:
            assert events == expected
        else:
            raise AssertionError("pre-lock error was swallowed")


def test_native_width_exactness():
    # A bool shared length is refused before the free/resolver
    # steps; a bool consumer result must not alias byte 1.
    events = []
    try:
        insert(_holder([0x111]), _producer(length=True),
               lambda h: 9, _consumer(1), events)
    except ValueError:
        pass
    else:
        raise AssertionError("bool length not refused")
    assert events == [("producer", 0)]
    events = []
    try:
        insert(_holder([0x111]), _producer(), lambda h: 9,
               _consumer(True), events)
    except ValueError:
        pass
    else:
        raise AssertionError("bool consumer result not refused")
    assert ("log", LOG_FILE, LOG_FORMAT, "component", 77, 42) \
        not in events
    # Wide length/result wrap at native width.
    events = []
    result = insert(_holder([0x111]),
                    _producer(length=(1 << 64) + 42),
                    lambda h: 9, _consumer(0x101), events)
    assert result == 1


def test_producer_pair_events_and_box_shapes():
    # A dict/bytes producer return is not the (heap, length)
    # pair; a non-list event sink is refused before the
    # producer runs; a dict box does not alias the dereference.
    for produced in ({0: "x", 42: "y"}, b"\x00*"):
        events = []
        try:
            insert(_holder([0x111]), lambda node: produced,
                   lambda h: 9, _consumer(1), events)
        except ValueError:
            pass
        else:
            raise AssertionError("producer shape not refused")
        assert events == [("producer", 0)]
    ran = []
    try:
        insert(_holder([0x111]),
               lambda node: ran.append(1) or ("tok", 42),
               lambda h: 9, _consumer(1), ())
    except ValueError:
        pass
    else:
        raise AssertionError("tuple events not refused")
    assert ran == []
    events = []
    try:
        wrapper({0: [_holder([0x111])]}, _producer(),
                lambda h: 9, _consumer(1), events)
    except ValueError:
        pass
    else:
        raise AssertionError("dict box not refused")
    assert events == []


def test_holder_node_and_callee_shapes_exact():
    class DuckNode:
        slot = 0x111
        next_node = None

    class DuckHolder:
        chain_head = _chain([0x111])
        inner_slot = 0x5D48710
        fallback_value = 77
        component = "component"

    # A duck holder/node or a non-callable producer/consumer
    # refuses before any event is recorded.
    for make in (
            lambda ev: insert(DuckHolder(), _producer(),
                              lambda h: 9, _consumer(1), ev),
            lambda ev: insert(Holder(DuckNode(), 0x5D48710, 77),
                              _producer(), lambda h: 9,
                              _consumer(1), ev),
            lambda ev: insert(_holder([0x111]), 42,
                              lambda h: 9, _consumer(1), ev),
            lambda ev: insert(_holder([0x111]), _producer(),
                              lambda h: 9, 42, ev)):
        events = []
        try:
            make(events)
        except ValueError:
            pass
        else:
            raise AssertionError("duck/non-callable spelling accepted")
        assert events == []
    # The resolver refuses before its call event, and stays
    # unread on the fallback arm.
    events = []
    try:
        insert(_holder([0x111], inner=0x222), _producer(), 42,
               _consumer(1), events)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable resolver accepted")
    assert ("resolver_call", 0x222) not in events
    events = []
    assert insert(_holder([0x111]), _producer(), 42,
                  _consumer(1), events) == 1
    # Links past the selected node stay unadvanced: a duck
    # node after the first differing slot is never touched.
    from seq_time_entry_insert_55670_115 import resolve_producer
    assert resolve_producer(iter([Node(0x111), DuckNode()])) == (0, 0x111)
    # The component spelling is read only on the log arm.
    holder = _holder([0x111])
    holder.component = 42
    events = []
    assert insert(holder, _producer(), lambda h: 9,
                  _consumer(1), events) == 1
    events = []
    try:
        insert(holder, _producer(), lambda h: 9,
               _consumer(0), events)
    except ValueError:
        pass
    else:
        raise AssertionError("non-string component accepted")
    assert not any(event[0] == "log" for event in events)



def test_deleted_modelled_fields_refuse_cleanly():
    # A field deleted after construction crashed raw with
    # AttributeError instead of refusing like every other
    # malformed spelling. Unread arms stay unread.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("deleted field accepted")

    for name in ("chain_head", "inner_slot", "fallback_value"):
        holder = _holder([0x111])
        delattr(holder, name)
        refuses(lambda h=holder: insert(
            h, _producer(), lambda h: 9, _consumer(1), []))
    holder = _holder([0x111])
    del holder.component
    refuses(lambda: insert(holder, _producer(), lambda h: 9,
                           _consumer(0), []))
    # The component is unread off the log arm, and the fallback
    # is unread on the resolver arm.
    events = []
    assert insert(holder, _producer(), lambda h: 9,
                  _consumer(1), events) == 1
    holder = _holder([0x111], inner=0x222)
    del holder.fallback_value
    events = []
    assert insert(holder, _producer(), lambda h: 9,
                  _consumer(1), events) == 1
    # A matching node's slot/next link are read; the selected
    # node's next link is never advanced.
    node = Node(EXPECTED_SLOT)
    del node.next_node
    refuses(lambda: insert(Holder(node, 0x5D48710, 77),
                           _producer(), lambda h: 9,
                           _consumer(1), []))
    node = Node(EXPECTED_SLOT)
    del node.slot
    refuses(lambda: insert(Holder(node, 0x5D48710, 77),
                           _producer(), lambda h: 9,
                           _consumer(1), []))
    node = Node(0x111)
    del node.next_node
    events = []
    assert insert(Holder(node, 0x5D48710, 77), _producer(),
                  lambda h: 9, _consumer(1), events) == 1


def test_consumer_base_exception_still_releases_lock():
    # The landing pad releases the lock on every unwind out
    # of the consumer; catching only Exception let a
    # KeyboardInterrupt/SystemExit skip the release.
    for exc in (KeyboardInterrupt(), SystemExit(3)):
        events = []

        def consume(target, r13, length, exc=exc):
            raise exc

        try:
            insert(_holder([0x111]), _producer(),
                   lambda h: 9, consume, events)
        except BaseException as raised:
            assert raised is exc
        else:
            raise AssertionError("base exception did not propagate")
        assert events[-2:] == [("release_landing",), ("resume",)], events
