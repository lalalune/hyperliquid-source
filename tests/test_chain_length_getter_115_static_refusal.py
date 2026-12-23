"""Static pointer refusal for tools/chain_length_getter_115.py.

_ptr formatted the rejected spelling with %r, invoking its
__repr__ (or a contained element's for list/dict spellings):
a raising repr replaced the ValueError with its own exception,
and any repr side effect ran on the refusal path itself.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from chain_length_getter_115 import chain_length  # noqa: E402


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


class _EvilFloat(float):
    calls = 0

    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")


class _EvilStr(str):
    calls = 0

    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")


def test_bad_head_spellings_refuse_statically():
    for bad in (_EvilInt(1), _EvilFloat(1.0), _EvilStr("h"),
                [_Evil()], {"k": _Evil()}):
        _Evil.calls = 0
        if hasattr(bad, "calls"):
            type(bad).calls = 0
        try:
            chain_length(bad, {"h": "h"})
        except ValueError:
            pass
        else:
            raise AssertionError("bad head spelling did not raise")
        assert _Evil.calls == 0
        if hasattr(bad, "calls"):
            assert type(bad).calls == 0


def test_bad_link_spelling_refuses_statically():
    _EvilInt.calls = 0
    try:
        chain_length("h", {"h": _EvilInt(1)})
    except ValueError:
        pass
    else:
        raise AssertionError("bad link spelling did not raise")
    assert _EvilInt.calls == 0


def test_well_formed_chains_unchanged():
    assert chain_length("h", {"h": "h"}) == 0
    assert chain_length("h", {"h": "a", "a": "h"}) == 1
