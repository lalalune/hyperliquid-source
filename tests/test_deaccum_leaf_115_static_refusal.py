"""Static exact-integer refusal for tools/deaccum_leaf_115.py.

_u64/_flag formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ValueError with its own
exception, and any repr side effect ran on the refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from deaccum_leaf_115 import deaccumulate  # noqa: E402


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


def _base():
    return {"fb0": 10, "fb8": 20, "fc0": 30}


def test_bad_flag_refuses_statically():
    for bad in (_Evil(), _EvilInt(1)):
        type(bad).calls = 0
        base = _base()
        try:
            deaccumulate(base, {"b5": bad, "80": 1, "88": 2})
        except ValueError:
            pass
        else:
            raise AssertionError("bad b5 did not raise")
        assert type(bad).calls == 0
        assert base == _base()


def test_bad_counter_refuses_statically_and_untouched():
    _Evil.calls = 0
    base = _base()
    base["fb0"] = _Evil()
    try:
        deaccumulate(base, {"b5": 1, "80": 1, "88": 2})
    except ValueError:
        pass
    else:
        raise AssertionError("bad fb0 did not raise")
    assert _Evil.calls == 0
    assert base["fb8"] == 20 and base["fc0"] == 30


def test_well_formed_unchanged():
    base = _base()
    assert deaccumulate(base, {"b5": 0, "80": 1, "88": 2}) is False
    assert base == _base()
    assert deaccumulate(base, {"b5": 1, "80": 1, "88": 2}) is True
    assert base == {"fb0": 11, "fb8": 18, "fc0": 29}
