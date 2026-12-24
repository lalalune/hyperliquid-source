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


import unittest as _unittest_2115
def _pinned_constants_refused_2115():
    # NODE_SIZE rebound to 0x18 silently changed the node sized-delete
    # size; NODE_SIZE deleted was never read on the empty arm.
    from tools import node_list_teardown_5aff0_115 as mod
    names = ('NODE_SIZE', 'MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.destroy({'nodes': [None], 'begin': 1000, 'count': 1, 'inline': False})
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.NODE_SIZE = 0x18
        try:
            refused()
        finally:
            mod.NODE_SIZE = saved['NODE_SIZE']
        del mod.NODE_SIZE
        try:
            refused()
        finally:
            mod.NODE_SIZE = saved['NODE_SIZE']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.destroy({'nodes': [None], 'begin': 1000,
                        'count': 1, 'inline': False}) == [
        ('free', 16), ('zero', 8), ('free_span', 8)]
    assert mod.destroy({'nodes': [], 'begin': 2000,
                        'count': 1, 'inline': True}) == [
        ('zero', 8)]
    assert mod.destroy({'nodes': [], 'begin': None,
                        'count': 0, 'inline': False}) == [
        ('zero', 0), ('free_span', 0)]



class PinnedConstantsRefused2115(_unittest_2115.TestCase):
    def test_pinned_constants_refused_2115(self):
        _pinned_constants_refused_2115()
