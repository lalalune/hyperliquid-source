"""Static exact-integer refusal for tools/rdx_getters_115.py.

_exact formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ValueError with its own
exception, and any repr side effect ran on the refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from rdx_getters_115 import getter_e, leaf550  # noqa: E402


class _Evil:
    calls = 0

    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")


class _EvilInt(int):
    calls = 0

    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")


def test_bad_field_refuses_statically():
    for bad in (_Evil(), _EvilInt(7)):
        type(bad).calls = 0
        try:
            leaf550({"slot68": {"field_e0": bad}})
        except ValueError:
            pass
        else:
            raise AssertionError("bad field_e0 did not raise")
        assert type(bad).calls == 0


def test_bad_count_refuses_statically_and_out_untouched():
    _Evil.calls = 0
    out = [None]
    try:
        getter_e(None, out, {"count": _Evil(), "ptr": 1})
    except ValueError:
        pass
    else:
        raise AssertionError("bad count did not raise")
    assert _Evil.calls == 0
    assert out == [None]


def test_well_formed_getters_unchanged():
    assert leaf550({"slot68": {"field_e0": 5}}) == 5
    out = [None]
    assert getter_e(None, out, {"count": 1, "ptr": 9}) == 1
    assert out == [9]
