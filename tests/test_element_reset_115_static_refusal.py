"""Static refusal for tools/element_reset_115.py.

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

def _refuses(fn):
    _Evil.calls = 0
    _EvilInt.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

from element_reset_115 import EMBEDDED, element_reset, string_field  # noqa: E402

def _obj():
    return {
        "dword_0x00": 1, "buf_0x08": bytearray(b"x"), "qword_0x10": 2,
        "field_0x20": 3, "buf_0x28": bytearray(b"y"), "qword_0x30": 4,
        "block_0x48": bytearray(0x38),
        "array_0x80": {"elements": [], "live": 0},
        "list_0xa8": {"head": None, "field_0xb0": 0,
                      "field_0xb8": 0, "field_0xc0": 9},
        "array_0xc8": {"elements": [], "live": 0},
        "array_0xe0": {"elements": [], "live": 0},
        "field_0xf8": 11, "field_0x100": 0, "field_0x110": 12,
        "field_0x118": 0, "field_0x128": 1, "field_0x130": 1,
        "field_0x134": 1, "buf_0x138": bytearray(b"z"),
        "field_0x140": 1, "field_0x158": 1, "field_0x15c": 1,
        "buf_0x160": bytearray(b"w"), "field_0x168": 1,
    }

def test_bad_values_refuse_statically():
    obj = _obj()
    obj["array_0x80"] = {"elements": [], "live": _Evil()}
    _refuses(lambda: element_reset(obj, lambda arg: None))
    obj = _obj()
    obj["array_0x80"] = {
        "elements": [{"field": string_field("heap", _EvilInt(1))}],
        "live": 1}
    _refuses(lambda: element_reset(obj, lambda arg: None))
    obj = _obj()
    obj["field_0xf8"] = _Evil()
    _refuses(lambda: element_reset(obj, lambda arg: None))

def test_well_formed_unchanged():
    obj = _obj()
    obj["array_0x80"] = {
        "elements": [{"field": string_field(EMBEDDED, 5)}], "live": 1}
    result = element_reset(obj, lambda arg: None)
    assert result == {"deletes": [], "node_calls": []}
    assert obj["array_0x80"]["live"] == 0
    assert obj["field_0x100"] == 11 and obj["field_0x118"] == 12
    assert obj["field_0x20"] == 3
