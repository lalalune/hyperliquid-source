"""Model tests for node #115 routine 0x5d5aff0 (node-list teardown)."""
from tools.node_list_teardown_5aff0_115 import destroy


def _holder(nodes, begin, count, inline=False):
    return {"nodes": nodes, "begin": begin, "count": count,
            "inline": inline}


def test_null_head_null_begin_count_zero_still_reaches_buffer_tail():
    holder = _holder([], None, 0)
    assert destroy(holder) == [("zero", 0), ("free_span", 0)]


def test_null_head_heap_buffer_zeroed_then_freed():
    holder = _holder([], 1000, 3)
    assert destroy(holder) == [("zero", 24), ("free_span", 24)]


def test_nodes_freed_in_walk_order_before_buffer_phase():
    holder = _holder([object(), object()], 1000, 2)
    assert destroy(holder) == [("free", 16), ("free", 16),
                               ("zero", 16), ("free_span", 16)]


def test_inline_buffer_zeroed_but_not_freed():
    holder = _holder([object()], 2000, 4, inline=True)
    assert destroy(holder) == [("free", 16), ("zero", 32)]


def test_empty_inline_holder_only_zeroes():
    holder = _holder([], 2000, 1, inline=True)
    assert destroy(holder) == [("zero", 8)]


def test_heap_begin_count_zero_reaches_zero_size_tail_free():
    holder = _holder([], 1000, 0)
    assert destroy(holder) == [("zero", 0), ("free_span", 0)]


def test_null_begin_nonzero_count_is_inconsistent():
    try:
        destroy(_holder([], None, 2))
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")


def test_node_payload_never_read_only_count_matters():
    holder = _holder([None, None, None], 1000, 0)
    assert destroy(holder) == [("free", 16), ("free", 16),
                               ("free", 16), ("zero", 0),
                               ("free_span", 0)]


def test_count_read_at_qword_width():
    # count * 8 wraps in qword arithmetic; a wide count reads low.
    assert destroy(_holder([], 1000, 1 << 61)) == [
        ("zero", 0), ("free_span", 0)]
    assert destroy(_holder([], 1000, (1 << 64) + 2)) == [
        ("zero", 16), ("free_span", 16)]
    # A count that reads as zero pairs with a null begin.
    assert destroy(_holder([], None, 1 << 64)) == [
        ("zero", 0), ("free_span", 0)]
    try:
        destroy(_holder([], 1000, True))
    except ValueError:
        pass
    else:
        raise AssertionError("bool count accepted")


def test_bool_begin_refused_like_bool_count():
    for bad in (False, True, 1.5, "x"):
        try:
            destroy(_holder([], bad, 2))
        except ValueError:
            pass
        else:
            raise AssertionError("malformed begin accepted: %r" % (bad,))


def test_exact_shapes_refused():
    class Q(int):
        pass

    class D(dict):
        pass

    for fn, label in [
        (lambda: destroy(_holder("abc", 1000, 1)),
         "string nodes did not raise"),
        (lambda: destroy(_holder([], 1000, Q(1))),
         "int-subclass count did not raise"),
        (lambda: destroy(D(nodes=[], begin=1000, count=1, inline=False)),
         "dict-subclass holder did not raise"),
    ]:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_exact_holder_and_events_shapes_refused():
    class S(str):
        pass

    class L(list):
        pass

    for fn, label in [
        (lambda: destroy(dict(_holder([], 1000, 1), x=1)),
         "extra holder field did not raise"),
        (lambda: destroy({"nodes": [], "begin": 1000, "inline": False}),
         "missing count did not raise"),
        (lambda: destroy({S("nodes"): [], "begin": 1000, "count": 1,
                          "inline": False}),
         "str-subclass holder key did not raise"),
        (lambda: destroy(_holder([], 1000, 1), events=()),
         "tuple events did not raise"),
        (lambda: destroy(_holder([], 1000, 1), events="ab"),
         "string events did not raise"),
        (lambda: destroy(_holder([], 1000, 1), events=L()),
         "list-subclass events did not raise"),
        (lambda: destroy(_holder([], None, 0, inline=True)),
         "inline null begin did not raise"),
        (lambda: destroy(_holder([], 1 << 64, 0, inline=True)),
         "inline wide-zero begin did not raise"),
    ]:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_events_aliasing_node_list_refused_before_any_event():
    # events is appended to while nodes is walked: one list in
    # both roles would grow as fast as it is iterated and the
    # teardown would never terminate.
    nodes = [object(), object()]
    holder = _holder(nodes, 1000, 1)
    try:
        destroy(holder, events=nodes)
    except ValueError:
        pass
    else:
        raise AssertionError("events aliasing nodes did not raise")
    assert len(nodes) == 2
    # A distinct events list still collects the same teardown.
    events = []
    assert destroy(holder, events=events) is events
    assert events == [("free", 16), ("free", 16),
                      ("zero", 8), ("free_span", 8)]


def test_refusals_do_not_render_untrusted_values():
    # A malformed field whose __repr__ raises must still surface
    # the model's static ValueError, not the repr's exception.
    class Evil:
        def __repr__(self):
            raise RuntimeError("repr boom")

    class EvilInt(int):
        def __repr__(self):
            raise RuntimeError("repr boom")

    for holder in (
            {"nodes": [], "begin": 1000, "count": EvilInt(1),
             "inline": False},
            _holder([], Evil(), 1),
            _holder(Evil(), 1000, 1),
            {Evil(): [], "begin": 1000, "count": 1, "inline": False}):
        try:
            destroy(holder)
        except ValueError as exc:
            str(exc).encode("utf-8")
        else:
            raise AssertionError("malformed holder did not raise")
    assert destroy(_holder([], 1000, 1)) == [("zero", 8),
                                             ("free_span", 8)]
