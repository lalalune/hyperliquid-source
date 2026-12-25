"""object_destructor_pair_115 static refusal.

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

class _EvilList(list):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn):
    for cls in (_Evil, _EvilInt, _EvilStr, _EvilList):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0 and _EvilList.calls == 0


from object_destructor_pair_115 import Object, destroy, deleting_destroy  # noqa: E402

def _stub(member, events):
    events.append(("member_body", member))

def test_bad_values_refuse_statically():
    # array: non-int numbers.Number spellings
    for bad in (_EvilInt(0), _EvilInt(1)):
        _refuses(lambda bad=bad: destroy(Object(array=bad, member="m"), [], _stub))
    # events: not an exact list
    _refuses(lambda: destroy(Object(array=None, member="m"), _EvilList(), _stub))
    _refuses(lambda: destroy(Object(array=None, member="m"), _Evil(), _stub))
    # member_destroy: not callable
    _refuses(lambda: destroy(Object(array=None, member="m"), [], _Evil()))
    # missing field
    obj = Object(array=None, member="m")
    del obj.array
    _refuses(lambda: destroy(obj, [], _stub))

def test_well_formed_unchanged():
    obj = Object(array="arr", member="m")
    events = []
    deleting_destroy(obj, events, _stub)
    assert [e[0] for e in events] == [
        "member_destroy", "member_body", "delete_array", "sized_delete_self"]
    assert obj.array_deleted is True and obj.freed is True
