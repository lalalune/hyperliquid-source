"""Static exact-integer refusal for tools/element_rate_pass_115.py.

_exact_int formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ElementRatePassError
with its own exception, and any repr side effect ran on the
refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from element_rate_pass_115 import (  # noqa: E402
    apply_element_rate_pass, compute_rate, make_element, make_obj)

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

def _refuses(fn):
    _Evil.calls = 0
    _EvilInt.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value did not raise ValueError")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

def test_bad_rate_fields_refuse_statically():
    _refuses(lambda: compute_rate(1, 1, 1, _Evil()))
    _refuses(lambda: compute_rate(_EvilInt(1), 1, 10, 1))
    _refuses(lambda: make_element(e10=_Evil()))
    _refuses(lambda: make_obj(count=_EvilInt(1)))

def test_bad_pass_fields_refuse_statically():
    _refuses(lambda: apply_element_rate_pass(
        {"f88": 0, "f90": 0, "f98": 0, "fa0": 0,
         "count": _Evil(), "groups": []}))
    element = make_element(e10=5)
    element["e78"] = _EvilInt(0)
    _refuses(lambda: apply_element_rate_pass(
        make_obj(fa0=0, count=1, groups=[[element]])))
    assert element["e10"] == 5

def test_well_formed_unchanged():
    assert compute_rate(2, 0, 10, 1) == 2
    assert compute_rate(9, 9, 9, 0) == 0
    element = make_element(e10=5, e80=1, e88=0, ea0=0, ea8=2)
    rate = apply_element_rate_pass(
        make_obj(fa0=0, count=1, groups=[[element]]))
    assert rate == 0
    assert element["e78"] == 7
