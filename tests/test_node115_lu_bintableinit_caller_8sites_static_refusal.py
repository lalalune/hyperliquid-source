"""node115_lu_bintableinit_caller_8sites static refusal: rejected values were %r-formatted, invoking __repr__ on the refusal path."""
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
    for cls in (_Evil, _EvilInt):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0

from node115_lu_bintableinit_caller_8sites import _int, _json_value  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: _int(_Evil(), "x", 0, 10))
    _refuses(lambda: _int(_EvilInt(3), "x", 0, 10))
    _refuses(lambda: _json_value(_Evil(), "x", False, frozenset(), 0))
    _refuses(lambda: _json_value([_Evil()], "x", False, frozenset(), 0))
    _refuses(lambda: _json_value({"a": _EvilInt(3)}, "x", False, frozenset(), 0))

def test_well_formed_unchanged():
    assert _int(3, "x", 0, 10) == 3
    assert _json_value({"a": [1, "y", None, True]}, "x", False, frozenset(), 0) == {"a": [1, "y", None, True]}
