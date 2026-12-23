"""teardown_558f0_115 static refusal.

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


from teardown_558f0_115 import teardown  # noqa: E402

def test_bad_values_refuse_statically():
    # pointer fields (_ptr): object / int-subclass / str-subclass spellings
    for bad in (_Evil(), _EvilInt(0), _EvilStr("r")):
        _refuses(lambda bad=bad: teardown(bad, None, 0, None, None, None))
    # exact-integer fields (_exact): cell_first and cond_code
    for bad in (_Evil(), _EvilInt(0), _EvilStr("0")):
        _refuses(lambda bad=bad: teardown(None, bad, 0, None, None, None))
        _refuses(lambda bad=bad: teardown(None, None, bad, None, None, None))

def test_well_formed_unchanged():
    assert teardown("r", 0, 0, "a38", "a28", "a18") == [
        ("release", "r"), ("sized_delete", "cell98", 8),
        ("cond_destroy", 0), ("delete_array", "38"),
        ("delete_array", "28"), ("delete_array", "18")]
    assert teardown(None, None, 0, None, None, None) == [("cond_destroy", 0)]
