"""recursive_teardown_115 static refusal.

Refusals formatted the rejected value with %r, invoking its
__repr__: a raising repr replaced the ValueError with its own
exception, and any repr side effect ran on the refusal path.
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

def _refuses(fn):
    for cls in (_Evil, _EvilInt, _EvilStr):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0


from recursive_teardown_115 import teardown  # noqa: E402

def test_bad_values_refuse_statically():
    # pointer refusal (_ptr): head spellings
    for bad in (_Evil(), _EvilInt(1), _EvilStr("a")):
        _refuses(lambda bad=bad: teardown(bad, {}))
    # map refusal (_masked_map): nodes mapping itself
    for bad in (_Evil(), _EvilInt(1), _EvilStr("a")):
        _refuses(lambda bad=bad: teardown(None, bad))
    # exact-map refusal (_entry_slots): entry carrying a bad value
    _refuses(lambda: teardown("a", {"a": {"next": _Evil(), "extra": 1}}))
    _refuses(lambda: teardown("a", {"a": _Evil()}))
    # cycle / unknown refusals stay ValueError
    _refuses(lambda: teardown("x", {}))
    _refuses(lambda: teardown("a", {
        "a": {"next": "b", "child": None},
        "b": {"next": "a", "child": None}}))

def test_well_formed_unchanged():
    assert teardown(None, {}) == []
    nodes = {
        "A": {"next": "B", "child": "C"},
        "B": {"next": None, "child": None},
        "C": {"next": "D", "child": "E"},
        "D": {"next": None, "child": None},
        "E": {"next": None, "child": None},
    }
    assert teardown("A", nodes) == ["E", "C", "D", "A", "B"]
