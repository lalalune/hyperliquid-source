"""count_range_destroy_115 static refusal.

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


from count_range_destroy_115 import (  # noqa: E402
    Node, StringField, destroy_counted_and_range)

_OFFSETS = (0x3B8, 0x398, 0x368, 0x2B8, 0x298, 0x278, 0x258, 0x238,
            0x218, 0x1F8, 0x1D8, 0x1B8, 0x198, 0x178, 0x158,
            0x40, 0x20, 0x00)

def _element(trees=None, strings=None):
    return {"trees": trees if trees is not None else {0x318: None, 0x2E8: None},
            "strings": strings if strings is not None else
            {off: StringField("inline") for off in _OFFSETS}}

def _obj(counted):
    return {"count": len(counted), "counted_base_present": True,
            "counted_elements": counted, "range_begin_present": True,
            "range_elements": []}

def test_bad_values_refuse_statically():
    _refuses(lambda: StringField(_Evil()))
    _refuses(lambda: StringField(_EvilStr("heap")))
    field = StringField("inline"); field.kind = _Evil()
    _refuses(field.delete_size)
    strings = {off: StringField("inline") for off in _OFFSETS}
    strings[0x00] = _Evil()
    _refuses(lambda: destroy_counted_and_range(
        _obj([_element(strings=strings)])))
    cyclic = Node(_Evil()); cyclic.next = cyclic
    _refuses(lambda: destroy_counted_and_range(_obj([_element(
        trees={0x318: cyclic, 0x2E8: None})])))

def test_well_formed_unchanged():
    assert destroy_counted_and_range(_obj([])) == []
    assert destroy_counted_and_range(_obj([_element()])) == []
    strings = {off: StringField("inline") for off in _OFFSETS}
    strings[0x3B8] = StringField("heap", 5)
    assert destroy_counted_and_range(
        _obj([_element(strings=strings)])) == [("delete-string", "0x3b8", 6)]
