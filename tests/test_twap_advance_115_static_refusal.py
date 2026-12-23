"""twap_advance_115 static refusal: _exact_case %r-formatted rejected case fields, invoking __repr__ on the refusal path."""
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

import twap_advance_115 as tool  # noqa: E402
CONST = dict(nanos_divisor=1e9, zero_test=0.0, step=30.0)
DEFAULT = (tool.pack_date(2000, 1), 0, 0)
def _spec(case, variant=""):
    case.family = getattr(case, "family", None) or tool.PERP
    return tool.spec_advance(case, CONST, DEFAULT, variant)

def test_bad_values_refuse_statically():
    _refuses(lambda: _spec(tool.AdvCase("x"), variant=_Evil()), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", lookup=_Evil())), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", oid=_Evil())), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", oid=_EvilInt(3))), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", date_none=_Evil())), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", users=_Evil())), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", users=(5, 2, 1, _Evil()))), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", now=_Evil())), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", behind=_Evil())), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", duration=_Evil())), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", owner=_Evil())), ValueError)
    _refuses(lambda: _spec(tool.AdvCase("x", side=_Evil())), ValueError)

def test_well_formed_unchanged():
    result = _spec(tool.AdvCase("x"))
    assert "events" in result and "state" in result
