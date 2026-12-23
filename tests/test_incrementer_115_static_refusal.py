"""incrementer_115 static refusal.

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


from incrementer_115 import increment_field70, site_disposition  # noqa: E402

def test_bad_values_refuse_statically():
    for bad in (_Evil(), _EvilInt(1), _EvilStr("a")):
        _refuses(lambda bad=bad: increment_field70(bad))
        _refuses(lambda bad=bad: increment_field70({0x70: bad}))
        _refuses(lambda bad=bad: site_disposition({0x70: 1}, bad))

def test_well_formed_unchanged():
    obj = {0x70: 41}
    assert increment_field70(obj) == 42 and obj[0x70] == 42
    assert increment_field70({0x70: 0xFFFFFFFF}) == 0
    assert site_disposition({0x70: 10}, 0) == 11
    assert site_disposition({0x70: 10}, 12345) is None
