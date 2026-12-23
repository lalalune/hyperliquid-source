"""pipeline_trim_115 static refusal.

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


from pipeline_trim_115 import (  # noqa: E402
    PipelineTrimError, pipeline_prologue, trim_trailing_empty_groups)

def test_bad_values_refuse_statically():
    _refuses(lambda: trim_trailing_empty_groups(_EvilInt(1), []),
             PipelineTrimError)
    _refuses(lambda: trim_trailing_empty_groups(1, [(_EvilInt(0), 0)]),
             PipelineTrimError)
    _refuses(lambda: trim_trailing_empty_groups(1, _Evil()),
             PipelineTrimError)
    _refuses(lambda: trim_trailing_empty_groups(1, [_Evil()]),
             PipelineTrimError)
    _refuses(lambda: pipeline_prologue(0, [], _EvilInt(1)),
             PipelineTrimError)
    _refuses(lambda: pipeline_prologue(0, [], 0, steps=_Evil()),
             PipelineTrimError)

def test_well_formed_unchanged():
    assert trim_trailing_empty_groups(2, ((0, 8), (8, 8))) == 1
    trimmed, seq, final = pipeline_prologue(1, [(0, 0)], 1)
    assert trimmed == 0 and final == "tail-direct"
    assert ("trim", 0) in seq
