"""composite_teardown_51010_115 static refusal.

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
    _Evil.calls = 0
    _EvilInt.calls = 0
    _EvilStr.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0

from composite_teardown_51010_115 import (  # noqa: E402
    CompositeObject, StringField, teardown_composite)

def test_bad_values_refuse_statically():
    _refuses(lambda: teardown_composite(_Evil()))
    _refuses(lambda: CompositeObject(first=_Evil()))
    _refuses(lambda: CompositeObject(second=_Evil()))
    _refuses(lambda: teardown_composite(
        CompositeObject(member=_EvilStr("x"))))
    _refuses(lambda: teardown_composite(
        CompositeObject(head_count=_EvilInt(1))))
    _refuses(lambda: teardown_composite(
        CompositeObject(first=[_Evil()])))
    _refuses(lambda: teardown_composite(CompositeObject(
        first=[StringField("p", 1, inline=_Evil())])))
    _refuses(lambda: teardown_composite(CompositeObject(
        first=[StringField(_EvilStr("p"), 1)])))
    _refuses(lambda: teardown_composite(CompositeObject(
        first=[StringField("p", _EvilInt(1))])))

def test_well_formed_unchanged():
    # An empty second array jumps past the re-walk (0x5d510a4).
    assert teardown_composite(CompositeObject()) == []
    obj = CompositeObject(
        member="m", first=[StringField("p", 4)],
        second=[StringField(None, 0, True)], head_count=2)
    assert teardown_composite(obj) == [
        ("destroy", "m"), ("delete", "m", 0x290),
        ("delete", "p", 5), ("rewalk_vacuous",),
        ("zero", "head_count")]
    assert obj.first_count == 0 and obj.head_count == 0
