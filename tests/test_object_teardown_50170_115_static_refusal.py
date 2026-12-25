"""Static refusal for tools/object_teardown_50170_115.py.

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

from object_teardown_50170_115 import (  # noqa: E402
    String, empty_obj, object_teardown)

def test_bad_values_refuse_statically():
    _refuses(lambda: object_teardown(_Evil()))
    obj = empty_obj()
    del obj["str_228"]
    obj[_EvilStr("str_228")] = String(None, 0, False)
    _refuses(lambda: object_teardown(obj))
    obj = empty_obj()
    obj["chain_288"] = _Evil()
    _refuses(lambda: object_teardown(obj))
    obj = empty_obj()
    obj["str_228"] = _Evil()
    _refuses(lambda: object_teardown(obj))
    obj = empty_obj()
    obj["str_228"] = String(None, 0, _Evil())
    _refuses(lambda: object_teardown(obj))
    obj = empty_obj()
    obj["str_228"] = String(_EvilInt(1), 0, True)
    _refuses(lambda: object_teardown(obj))

def test_well_formed_unchanged():
    assert object_teardown(empty_obj()) == []
    obj = empty_obj()
    obj["str_228"] = String(0x100, 4, True)
    assert object_teardown(obj) == [("delete", 0x100, 5)]
