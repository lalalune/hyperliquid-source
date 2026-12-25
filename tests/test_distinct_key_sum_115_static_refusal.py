"""distinct_key_sum_115 static refusal.

Refusals formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the refusal exception with its
own, and any repr side effect ran on the refusal path.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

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

class _EvilStr(str):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn, exc=ValueError):
    for cls in (_Evil, _EvilInt, _EvilStr):
        cls.calls = 0
    try:
        fn()
    except exc:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0


from distinct_key_sum_115 import distinct_key_sum, value_of  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: distinct_key_sum(_EvilInt(1), {}, {}))
    _refuses(lambda: value_of({"field10": _Evil()}))
    _refuses(lambda: value_of({"field10": _EvilInt(1)}))
    _refuses(lambda: value_of({"field10": _EvilStr("1")}))
    nodes = {_EvilInt(1): {"next": 1, "entries": []}}
    _refuses(lambda: distinct_key_sum(1, nodes, {}))
    nodes = {"h": {"next": "a", "entries": []},
             "a": {"next": "h", "entries": [{"obj": "o"}]}}
    _refuses(lambda: distinct_key_sum(
        "h", nodes, {"o": {"key": _Evil(), "field10": 0}}))

def test_well_formed_unchanged():
    assert value_of({"key": 0, "field10": 0}) == 62
    nodes = {"h": {"next": "a", "entries": []},
             "a": {"next": "h", "entries": [{"obj": "o"}]}}
    assert distinct_key_sum(
        "h", nodes, {"o": {"key": 7, "field10": 100}}) == 162
