"""rmp_signable_window static refusal: rejected values were %r-formatted, invoking __repr__ on the refusal path."""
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
def _refuses(fn, exc):
    for cls in (_Evil, _EvilInt, _EvilStr):
        cls.calls = 0
    try:
        fn()
    except exc:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0 and _EvilStr.calls == 0

from rmp_signable_window import _digest, _int, _section_row, _text, flatten, sha256_file  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: _int(_Evil(), "x"), AssertionError)
    _refuses(lambda: _int(_EvilInt(3), "x"), AssertionError)
    _refuses(lambda: _text(_Evil(), "x"), AssertionError)
    _refuses(lambda: _text(_EvilStr(""), "x"), AssertionError)
    _refuses(lambda: _digest(_Evil(), "x"), AssertionError)
    _refuses(lambda: _digest(_EvilStr("zz"), "x"), AssertionError)
    _refuses(lambda: _section_row(_Evil(), "x"), AssertionError)
    _refuses(lambda: _section_row({"addr": _Evil()}, "x"), AssertionError)
    _refuses(lambda: sha256_file(_Evil()), AssertionError)
    _refuses(lambda: flatten(_Evil(), (), []), AssertionError)
    _refuses(lambda: flatten({"a": 1}, (_Evil(),), []), AssertionError)
    _refuses(lambda: flatten({"a": _Evil()}, (), []), AssertionError)

def test_well_formed_unchanged():
    out = []
    flatten({"a": 1, "b": {"c": "x"}}, (), out)
    assert out == [(("a",), 1), (("b", "c"), "x")]
    assert _int(3, "x") == 3 and _text("y", "x") == "y"
