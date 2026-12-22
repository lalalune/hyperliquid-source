"""Static exact-integer refusal for tools/element_prepare_115.py.

_exact formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ValueError with its own
exception, and any repr side effect ran on the refusal path.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from element_prepare_115 import count_total, element_prepare  # noqa: E402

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

def test_bad_field_refuses_statically():
    _refuses(lambda: count_total(
        {"field_0x00": _Evil(), "first": [], "second": []}))
    _refuses(lambda: count_total(
        {"field_0x00": _EvilInt(1), "first": [], "second": []}))

def test_bad_field_prepare_refuses_before_guard():
    holder = {"counter": 0, "ready": 0}
    log = []
    _refuses(lambda: element_prepare(
        holder,
        {"field_0x00": _Evil(), "first": [], "second": []},
        lambda e: None, guard_log=log))
    assert holder == {"counter": 0, "ready": 0}
    assert log == []

def test_well_formed_unchanged():
    assert count_total(
        {"field_0x00": 3, "first": [], "second": []}) == 3
    holder = {"counter": 0, "ready": 0}
    element = {"name": "a"}
    seen = []
    log = element_prepare(
        holder,
        {"field_0x00": 1, "first": [element], "second": []},
        lambda e: seen.append(e["name"]))
    assert seen == ["a"]
    assert element["zeroed_0xa88"] is True
    assert holder == {"counter": 1, "ready": 1}
    assert log == [("acquire", 9), ("release",)]
