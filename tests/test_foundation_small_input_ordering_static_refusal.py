"""foundation_small_input_ordering static refusal: as_int/hex_bytes/_exact_keys %r-formatted rejected values (eagerly, as require() arguments), invoking __repr__ on the refusal path."""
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

from foundation_small_input_ordering import CheckError, _exact_keys, as_int, hex_bytes  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: as_int(_Evil()), CheckError)
    _refuses(lambda: as_int(_EvilStr("0X10")), CheckError)
    _refuses(lambda: hex_bytes(_Evil()), CheckError)
    _refuses(lambda: hex_bytes(_EvilStr("zz")), CheckError)
    _refuses(lambda: _exact_keys({"a": 1, _Evil(): 2}, ("a",), "x"), CheckError)
    _refuses(lambda: _exact_keys({"b": 1}, ("a",), "x"), CheckError)

def test_well_formed_unchanged():
    assert as_int("0x10") == 16 and as_int(7) == 7
    assert hex_bytes("0aFF".lower()) == b"\x0a\xff"
    assert _exact_keys({"a": 1}, ("a",), "x") == {"a": 1}
