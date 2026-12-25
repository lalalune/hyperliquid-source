"""Static-refusal tests for flanking getters + filter-policy dispatch (#115).

A rejected non-int value must be refused with ValueError without
formatting it: ``%r`` formatting invoked the rejected value's
``__repr__``, so a raising/lying repr replaced the ValueError (or ran
caller code) on the refusal path itself.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from filter_policy_dispatch_115 import ControlBlock, SharedSlot  # noqa: E402
from flanking_getters_115 import (  # noqa: E402
    delegating_getter, refresh_field_getter, virtual_getter)


class BadRepr:
    def __init__(self):
        self.repr_calls = 0

    def __repr__(self):
        self.repr_calls += 1
        raise RuntimeError("repr must not run on the refusal path")


def _expect_value_error(run):
    try:
        run()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_flanking_getters_refuse_bad_repr_without_formatting():
    bad = BadRepr()
    out = [None]
    _expect_value_error(lambda: virtual_getter(
        out, {"vptr": {"slot478": lambda obj: bad}}))
    assert out == [None]
    _expect_value_error(lambda: delegating_getter(
        {"field788": {"field28": {}}}, out, lambda sub: bad))
    assert out == [None]
    _expect_value_error(lambda: refresh_field_getter(
        out, {"field700": None, "field1440": bad}, lambda arg: None))
    assert out == [None]
    assert bad.repr_calls == 0


def test_flanking_getters_still_accept_exact_ints():
    out = [None]
    assert virtual_getter(
        out, {"vptr": {"slot478": lambda obj: 0x1AB}}) == 1
    assert out == [0xAB]
    assert delegating_getter(
        {"field788": {"field28": {}}}, out, lambda sub: -1) == 1
    assert out == [(1 << 64) - 1]
    assert refresh_field_getter(
        out, {"field700": None, "field1440": 0xFFFFFFFF},
        lambda arg: None) == 1
    assert out == [-1]


def test_dispatch_release_refuses_bad_repr_count_without_formatting():
    for field in ("use_count", "weak_count"):
        bad = BadRepr()
        control = ControlBlock(object())
        setattr(control, field, bad)
        slot = SharedSlot()
        slot.object = "policy"
        slot.control = control
        _expect_value_error(slot.release)
        # Refusal happens before any release/replacement.
        assert slot.control is control
        assert slot.object == "policy"
        assert control.disposed is False
        assert control.destroyed is False
        assert bad.repr_calls == 0


def test_dispatch_store_refuses_bad_repr_old_count():
    bad = BadRepr()
    old = ControlBlock(object())
    old.use_count = bad
    slot = SharedSlot()
    slot.object = "old-policy"
    slot.control = old
    new = ControlBlock(object())
    _expect_value_error(lambda: slot.store("new-policy", new))
    assert slot.control is old
    assert slot.object == "old-policy"
    assert bad.repr_calls == 0


def test_dispatch_release_still_releases_live_counts():
    control = ControlBlock(object())
    slot = SharedSlot()
    slot.object = "policy"
    slot.control = control
    assert slot.release() is control
    assert slot.control is None
    assert control.use_count == 0
    assert control.weak_count == 0
    assert control.disposed is True
    assert control.destroyed is True


if __name__ == "__main__":
    for _name, _fn in sorted(list(globals().items())):
        if _name.startswith("test_"):
            _fn()
            print("ok", _name)
