"""Tests for the node #115 routine 0x5d52e60 model (RE-001 drain-and-flush).

Run directly (pytest is not installed on this VM):
    python3 -c "import importlib.util; ..."
or through the packet's verify.py, which runs every test_* function here.
"""
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from drain_and_flush_52e60_115 import (  # noqa: E402
    HEAD, drain, flush, unlink)

MOD = 10


def _rec(next_, key, str_a=("a", None), str_b=("b", None),
          f50=1, f58=2, f60=3):
    return {"next": next_, "key": key, "str_a": str_a, "str_b": str_b,
            "f50": f50, "f58": f58, "f60": f60}


def test_drain_a_order_null_skip_and_chunk_reset():
    ops = drain([["e1", None, "e2"], ["e3"]], "A", 0x58)
    assert ops == [
        ("guard_open", 0x606CA40),
        ("guard_close", 0x60D52F0), ("destroy", "A", 0x58, "e1"),
        ("guard_open", 0x606CA40),
        ("guard_close", 0x60D52F0), ("skip_null", "A"),
        ("guard_open", 0x606CA40),
        ("chunk_reset", 0x200),
        ("guard_close", 0x60D52F0), ("destroy", "A", 0x58, "e2"),
        ("guard_open", 0x606CA40),
        ("chunk_reset", 0x200),
        ("guard_close", 0x60D52F0), ("destroy", "A", 0x58, "e3"),
        ("guard_open", 0x606CA40),
    ]


def test_drain_b_uses_290_destroy_no_entry_guard():
    ops = drain([["b1"]], "B", 0x290, entry_guard=False)
    assert ops == [
        ("chunk_reset", 0x200),
        ("guard_close", 0x60D52F0), ("destroy", "B", 0x290, "b1"),
        ("guard_open", 0x606CA40),
    ]


def test_unlink_head_same_bucket_links_head_only():
    records = {"r1": _rec("r2", 12), "r2": _rec(None, 22)}
    table = {2: HEAD}
    head, ops = unlink(table, "r1", "r1", records, MOD)
    assert head == "r2"
    assert ops == [("store", ("next", HEAD), "r2")]
    assert table == {2: HEAD}


def test_unlink_second_element_cross_bucket():
    records = {"r1": _rec("r2", 2), "r2": _rec("r3", 12),
               "r3": _rec(None, 25)}
    table = {2: "r1"}
    head, ops = unlink(table, "r1", "r2", records, MOD)
    assert head == "r1"
    assert ops == [
        ("store", ("bucket", 5), "r1"),
        ("store", ("bucket", 2), None),
        ("store", ("next", "r1"), "r3"),
    ]
    assert table == {2: None, 5: "r1"}
    assert records["r1"]["next"] == "r3"


def test_unlink_deep_chain_same_bucket_links_only():
    records = {"r1": _rec("r2", 2), "r2": _rec("r3", 12),
               "r3": _rec(None, 22)}
    table = {2: "r1"}
    head, ops = unlink(table, "r1", "r3", records, MOD)
    assert head == "r1"
    assert ops == [("store", ("next", "r2"), None)]
    assert table == {2: "r1"}


def test_unlink_head_null_successor_clears():
    records = {"r1": _rec(None, 12)}
    table = {2: HEAD}
    head, ops = unlink(table, "r1", "r1", records, MOD)
    assert head is None
    assert ops == [
        ("store", ("head",), None),
        ("store", ("bucket", 2), None),
        ("store", ("next", HEAD), None),
    ]
    assert table == {2: None}


def test_unlink_missing_record_raises():
    records = {"r1": _rec(None, 2), "r2": _rec(None, 12)}
    table = {2: "r1"}
    try:
        unlink(table, "r1", "r2", records, MOD)
    except ValueError:
        return
    raise AssertionError("expected ValueError for a missing record")


def test_not_present_refusals_never_render_refused_id():
    # A refused id whose __repr__ raises must still refuse with
    # the documented ValueError, on every not-present arm.
    class Boom:
        def __repr__(self):
            raise RuntimeError("repr exploded")

    cases = (
        # unlink(): record_id arm.
        lambda: unlink({2: HEAD}, "r1", Boom(),
                       {"r1": _rec(None, 2)}, MOD),
        # _unlink() nxt(): bucket-chain node arm.
        lambda: unlink({2: Boom()}, "r1", "r1",
                       {"r1": _rec(None, 2)}, MOD),
        # flush(): head arm.
        lambda: flush([], [], {}, {}, MOD, Boom(), 1, 1),
    )
    for case in cases:
        try:
            case()
            raise AssertionError("exploding-repr id did not raise")
        except ValueError:
            pass
    # Normal missing-id refusals still raise ValueError.
    try:
        unlink({2: HEAD}, "r1", "ghost", {"r1": _rec(None, 2)}, MOD)
        raise AssertionError("missing record did not raise")
    except ValueError:
        pass


def test_full_flush_two_records_tail_and_disposal_order():
    records = {
        "r1": _rec("r2", 12, str_a=("a1", None), str_b=("b1", 7),
                    f50=11, f58=12, f60=13),
        "r2": _rec(None, 22, str_a=("a2", None), str_b=("b2", None),
                    f50=21, f58=22, f60=23),
    }
    ops, state = flush([["e1"]], [], records, {2: HEAD}, MOD, "r1", 2, 5)
    assert state["head"] is None
    assert state["count"] == 0
    assert state["tail_counter"] == 4
    assert state["table"] == {2: None}
    emits = [op for op in ops if op[0] == "emit"]
    assert emits == [
        ("emit", 0x5E4B7C0, 13, "a1", "b1", 11, 12),
        ("emit", 0x5E4B7C0, 23, "a2", "b2", 21, 22),
    ]
    # Record r1: string B disposed (sized, capacity 7 + 1) before string A.
    first = ops.index(("dispose_string", "B", "sized", 8))
    assert ops[first + 1] == ("dispose_string", "A", "short")
    assert ops[first + 2] == ("free", 0x68, "r1")
    assert ops[first + 3] == ("count", 1)
    assert ops[-3:] == [("tail_count", 4), ("tail_call", 0x60D57C0),
                        ("tail_jump", 0x60D52F0)]


def test_flush_zero_count_drains_then_tail_only():
    ops, state = flush([], [], {}, {}, MOD, None, 0, 9)
    assert state == {"head": None, "count": 0, "tail_counter": 8,
                     "table": {}}
    assert not [op for op in ops if op[0] == "emit"]
    assert ops[-3:] == [("tail_count", 8), ("tail_call", 0x60D57C0),
                        ("tail_jump", 0x60D52F0)]


def test_flush_heap_build_outputs_dispose_sized():
    records = {"r1": _rec(None, 12)}
    ops, _state = flush([], [], records, {2: HEAD}, MOD, "r1", 1, 1,
                        build=lambda text: (text, 3))
    assert ("dispose_string", "outB", "sized", 4) in ops
    assert ("dispose_string", "outA", "sized", 4) in ops


def test_tail_counter_zero_wraps_as_dword():
    # 0x5d53144: subl $0x1,0x1444(%rbp); the packet records the tail
    # arithmetic as a wrapping subtract of 1, and no invariant in the
    # packet or its sole caller excludes a zero dword here.
    ops, state = flush([], [], {}, {}, MOD, None, 0, 0)
    assert state["tail_counter"] == 0xFFFFFFFF
    assert ("tail_count", 0xFFFFFFFF) in ops


def test_flush_count_qword_width():
    ops, state = flush([], [], {}, {}, MOD, None, 1 << 64, 9)
    assert state == {"head": None, "count": 0, "tail_counter": 8,
                     "table": {}}
    assert not [op for op in ops if op[0] == "emit"]


def test_unlink_key_qword_width():
    records = {"r1": _rec("r2", (1 << 64) + 12), "r2": _rec(None, 22)}
    table = {2: HEAD}
    head, ops = unlink(table, "r1", "r1", records, MOD)
    assert head == "r2"
    assert ops == [("store", ("next", HEAD), "r2")]


def test_flush_callback_fields_native_width():
    records = {"r1": _rec(None, 12, f50=(1 << 32) + 11,
                          f58=(1 << 64) + 12, f60=(1 << 32) + 13)}
    ops, state = flush([], [], records, {2: HEAD}, MOD, "r1", 1, 1)
    assert ("emit", 0x5E4B7C0, 13, "a", "b", 11, 12) in ops
    assert state["count"] == 0


def test_flush_heap_capacity_qword_width():
    records = {"r1": _rec(None, 12, str_a=("a", (1 << 64) + 3))}
    ops, _state = flush([], [], records, {2: HEAD}, MOD, "r1", 1, 1)
    assert ("dispose_string", "A", "sized", 4) in ops


def test_flush_drains_before_count_and_skips_records_on_zero():
    order = []

    def recording(chunks, label, *args, **kwargs):
        order.append(label)
        return drain(chunks, label, *args, **kwargs)

    with mock.patch.dict(flush.__globals__, {"drain": recording}):
        try:
            flush([[None]], [[None]], {}, {}, None, None, True, 0)
        except ValueError as exc:
            assert "record count" in str(exc)
        else:
            raise AssertionError("invalid record count accepted")
    assert order == ["A", "B"]
    _, state = flush([], [], {"stale": None}, {}, None, None, 1 << 64, 1)
    assert state["count"] == state["tail_counter"] == 0


def test_flush_saves_callback_fields_before_unlink_and_disposal():
    # Competing invalid fields expose read order. The qword at +0x58
    # precedes +0x50, then +0x60, all before the first div and free.
    for name in ("f58", "f50", "f60"):
        record = _rec(None, 12, str_b=("b", "bad capacity"))
        record[name] = None
        try:
            flush([], [], {"r": record}, {2: HEAD}, 0, "r", 1, 1)
        except ValueError as exc:
            assert name in str(exc)
        else:
            raise AssertionError("invalid callback field accepted")


def test_exact_shapes_refuse():
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError")

    class LyingDict(dict):
        pass

    refuses(lambda: drain([("e1",)], "A", 0x58))
    refuses(lambda: drain([["e1"]], "A", 0x58, entry_guard=1))
    refuses(lambda: flush([], [], {"r": _rec(None, 2)}, {2: HEAD},
                          MOD, "r", 1, 1, build=42))
    refuses(lambda: flush([], [], {"r": _rec(None, 2)}, {2: HEAD},
                          MOD, "r", 1, 1, build=lambda text: "xy"))
    refuses(lambda: flush([], [], {"r": _rec(None, 2)}, {2: HEAD},
                          MOD, "r", 1, 1,
                          build=lambda text: (text, "bad")))
    refuses(lambda: flush([], [], {"r": _rec(None, 2, str_a="ab")},
                          {2: HEAD}, MOD, "r", 1, 1))
    # Zero modulus refused as ValueError, not a raw ZeroDivisionError
    # after the builds.
    refuses(lambda: flush([], [], {"r": _rec(None, 2)}, {2: HEAD},
                          0, "r", 1, 1))
    refuses(lambda: unlink({2: HEAD}, "r", "r", {"r": _rec(None, 2)}, 0))
    refuses(lambda: flush([], [], {}, {}, MOD, "ghost", 1, 1))
    refuses(lambda: flush([], [], LyingDict({"r": _rec(None, 2)}),
                          {2: HEAD}, MOD, "r", 1, 1))
    record = _rec(None, 2)
    del record["f58"]
    refuses(lambda: flush([], [], {"r": record}, {2: HEAD},
                          MOD, "r", 1, 1))

import unittest

class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Frozen(frozenset):
            pass
        self.assertIn(('destroy', 'A', 0x58, 'e1'), drain([['e1']], 'A', 0x58))
        _head, _ops = unlink({2: HEAD}, 'r', 'r', {'r': {'next': None, 'key': 2}}, 10)
        self.assertIsNone(_head)
        _ops2, _state = flush([], [], {}, {}, 10, None, 0, 1)
        self.assertEqual(_state['tail_counter'], 0)
        for fn, args, kw in ((drain, (Keys([['e1']]), 'A', 0x58), {}),
                         (drain, ([['e1']], Text('A'), 0x58), {}),
                         (drain, ([['e1']], 'A', True), {}),
                         (drain, ([['e1']], 'A', 0x58), {'entry_guard': 1}),
                         (unlink, (Map({2: HEAD}), 'r', 'r', {'r': {'next': None, 'key': 2}}, 10), {}),
                         (unlink, ({2: HEAD}, 'r', 'r', Map({'r': {'next': None, 'key': 2}}), 10), {}),
                         (unlink, ({2: HEAD}, 'r', 'r', {'r': {'next': None, 'key': 2}}, True), {}),
                         (flush, (Keys([]), [], {}, {}, 10, None, 0, 1), {}),
                         (flush, ([], [], Map({}), {}, 10, None, 0, 1), {}),
                         (flush, ([], [], {}, {}, True, None, 0, 1), {}),
                         (flush, ([], [], {}, {}, 10, None, True, 1), {}),
                         (flush, ([], [], {}, {}, 10, None, 0, Va(1)), {})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kw)


class PinnedConstants0815Test(unittest.TestCase):
    def test_pinned_constants_refused_0815(self):
        # HEAD rebound stopped matching the sentinel in bucket slots, so
        # unlink refused a removable head record;
        # guard/emit/tail/record/chunk constants rebound spelled other
        # callees and free sizes in the ops while every check passed; masks
        # rebound read keys/counts/tail counter at the wrong width; any name
        # deleted crashed raw or passed silently. The names could be rebound
        # or deleted unchecked.
        import drain_and_flush_52e60_115 as mod
        names = ('HEAD', 'GUARD_OPEN', 'GUARD_CLOSE', 'DESTROY_A', 'DESTROY_B',
                 'BUILD', 'EMIT', 'TAIL_CALL', 'RECORD_SIZE', 'CHUNK_SIZE',
                 'MASK64', 'MASK32')
        saved = {name: getattr(mod, name) for name in names}
        def refused():
            try:
                mod.flush([], [], {}, {}, 10, None, 0, 1)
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
            mod.HEAD = 'head'
            try:
                refused()
            finally:
                mod.HEAD = saved['HEAD']
            del mod.GUARD_OPEN
            try:
                refused()
            finally:
                mod.GUARD_OPEN = saved['GUARD_OPEN']
        finally:
            for name, value in saved.items():
                setattr(mod, name, value)
        assert mod.HEAD == 'HEAD'
        assert mod.GUARD_OPEN == 0x606ca40
        assert mod.RECORD_SIZE == 0x68
        assert mod.CHUNK_SIZE == 0x200
        _ops, _state = mod.flush([], [], {}, {}, 10, None, 0, 1)
        assert _state['tail_counter'] == 0


if __name__ == '__main__':
    unittest.main()
