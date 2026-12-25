"""Static-refusal tests for last-index predicate + lazy-init callback (#115).

A rejected non-int value must be refused with ValueError without
formatting it: ``%r`` formatting invoked the rejected value's
``__repr__``, so a raising/lying repr replaced the ValueError (or ran
caller code) on the refusal path itself.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from last_index_predicate_115 import (  # noqa: E402
    last_index_predicate, predicate_from_obj)
from lazy_init_callback_115 import callback, lazy_init  # noqa: E402


class BadRepr:
    def __init__(self):
        self.repr_calls = 0

    def __repr__(self):
        self.repr_calls += 1
        raise RuntimeError("repr must not run on the refusal path")


class BadInt(int):
    """An int subclass (refused as a pointer qword) with a raising repr."""

    repr_calls = 0

    def __repr__(self):
        type(self).repr_calls += 1
        raise RuntimeError("repr must not run on the refusal path")


def _expect_value_error(run):
    try:
        run()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_last_index_refuses_bad_repr_without_formatting():
    bad = BadRepr()
    # Each native-width field is refused at its own read site.
    _expect_value_error(lambda: last_index_predicate(bad, 2, 0, 3))
    _expect_value_error(lambda: last_index_predicate(1, bad, 0, 3))
    _expect_value_error(lambda: last_index_predicate(1, 0, bad, 3))
    _expect_value_error(lambda: last_index_predicate(1, 2, 0, bad))
    _expect_value_error(
        lambda: predicate_from_obj({"link_byte": bad, "count": 3}, 2, 0))
    _expect_value_error(
        lambda: predicate_from_obj({"link_byte": 1, "count": bad}, 2, 0))
    assert bad.repr_calls == 0


def test_last_index_still_accepts_exact_ints():
    assert last_index_predicate(1, 2, 0, 3) == 1
    assert last_index_predicate(1, 1, 0, 3) == 0
    assert last_index_predicate(0, 2, 0, 3) == 0
    assert last_index_predicate(1, 0, 0, 3) == 0
    # count-minus-one and the index compare wrap at 32 bits.
    assert last_index_predicate(1, -1, 1, 0) == 1
    assert predicate_from_obj({"link_byte": 1, "count": 3}, 2, 0) == 1


def test_lazy_init_refuses_bad_repr_without_formatting():
    bad = BadRepr()
    # flag10 byte, read before the callback arm is chosen.
    holder = {"inner": {"first": 1, "field20": 0, "field18": 10},
              "cb_arg": 3, "flag10": bad}
    _expect_value_error(lambda: lazy_init(holder))
    assert holder["inner"]["field18"] == 10
    # field20 qword, read on the [inner] == 0 arm.
    holder = {"inner": {"first": 0, "field20": bad, "field18": 10},
              "cb_arg": 3, "flag10": 0}
    _expect_value_error(lambda: lazy_init(holder))
    assert holder["flag10"] == 0
    # cb_arg reaches the callback amount on the subtract arm; the
    # refusal leaves field18 and the flag untouched.
    holder = {"inner": {"first": 1, "field20": 0, "field18": 10},
              "cb_arg": bad, "flag10": 0}
    _expect_value_error(lambda: lazy_init(holder))
    assert holder["inner"]["field18"] == 10
    assert holder["flag10"] == 0
    # Callback amount / field18 directly.
    inner = {"first": 1, "field18": 10}
    _expect_value_error(lambda: callback(inner, bad))
    assert inner["field18"] == 10
    _expect_value_error(lambda: callback({"first": 1, "field18": bad}, 3))
    assert bad.repr_calls == 0


def test_lazy_init_refuses_bad_int_pointer_without_formatting():
    BadInt.repr_calls = 0
    # An int-subclass pointer qword is refused, not formatted.
    _expect_value_error(lambda: lazy_init(
        {"inner": BadInt(1), "cb_arg": 3, "flag10": 0}))
    _expect_value_error(lambda: callback(
        {"first": BadInt(1), "field18": 10}, 3))
    assert BadInt.repr_calls == 0


def test_lazy_init_still_accepts_exact_ints():
    holder = {"inner": {"first": 1, "field20": 0, "field18": 10},
              "cb_arg": 3, "flag10": 0}
    lazy_init(holder)
    assert holder["inner"]["field18"] == 7
    assert holder["flag10"] == 1
    # Set flag returns at once; the callback does not run.
    holder = {"inner": {"first": 1, "field20": 0, "field18": 10},
              "cb_arg": 3, "flag10": 1}
    lazy_init(holder)
    assert holder["inner"]["field18"] == 10
    assert holder["flag10"] == 1
    # Null [inner] callback arm never reads its amount.
    bad = BadRepr()
    inner = {"first": 0, "field18": 10}
    callback(inner, bad)
    assert inner["field18"] == 10
    assert bad.repr_calls == 0
