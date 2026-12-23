"""accessor_parents static refusal: rejected values were !r-formatted, invoking __repr__ on the refusal path."""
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

from accessor_parents import _exact_int, canonical, hx, require  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: require(_Evil(), "x"))
    _refuses(lambda: require(_EvilInt(1), "x"))
    _refuses(lambda: _exact_int(_Evil(), "x"))
    _refuses(lambda: _exact_int(_EvilInt(3), "x"))
    _refuses(lambda: canonical({"a": _Evil()}))
    _refuses(lambda: canonical({"a": [_EvilInt(3)]}))
    _refuses(lambda: canonical({"a": (_Evil(),)}))

def test_well_formed_unchanged():
    require(True, "x")
    assert _exact_int(3, "x") == 3 and hx(255) == "0xff"
    assert canonical({"a": 1}) == '{\n "a": 1\n}\n'
