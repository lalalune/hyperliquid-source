"""record_teardown_593f0_115 static refusal.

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


from record_teardown_593f0_115 import dispose_field, record_teardown  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: dispose_field(_Evil()))
    _refuses(lambda: dispose_field(("short", _Evil())))
    _refuses(lambda: dispose_field(("bogus",)))
    _refuses(lambda: dispose_field((_EvilStr("bogus"),)))
    _refuses(lambda: dispose_field(("heap", 1, _Evil())))
    _refuses(lambda: record_teardown({"elements": _EvilList(), "buffer": 0x130}))
    _refuses(lambda: record_teardown({"elements": [_Evil()], "buffer": 0x130}))

def test_well_formed_unchanged():
    short = ("short",)
    assert record_teardown({"elements": [[short] * 4], "buffer": 0x130}) == [
        (0, 0, "skip_short_field"), (0, 1, "skip_short_field"),
        (0, 2, "skip_short_field"), (0, 3, "skip_short_field"),
        ("free_buffer", 0x130)]
    assert dispose_field(("heap", 0x0F)) == ("free_field", 0x10)
