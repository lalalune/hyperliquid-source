"""tombstone_cache_destruction_115 static refusal.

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

class _EvilFloat(float):
    calls = 0
    def __repr__(self):
        type(self).calls += 1
        raise RuntimeError("repr boom")

def _refuses(fn):
    for cls in (_Evil, _EvilInt, _EvilStr, _EvilFloat):
        cls.calls = 0
    try:
        fn()
    except ValueError:
        pass
    else:
        raise AssertionError("malformed value was not refused")
    assert _Evil.calls == 0 and _EvilInt.calls == 0
    assert _EvilStr.calls == 0 and _EvilFloat.calls == 0


import tombstone_cache_destruction_115 as m  # noqa: E402

def test_bad_values_refuse_statically():
    _refuses(lambda: m.depth_limit(_EvilInt(8)))
    _refuses(lambda: m.SharedPtrChain(
        m.Cache(entries=None), use_count=_EvilInt(1),
        weak_count=1).inner_dispose())
    _refuses(lambda: m.dispose(
        m.Cache(entries=[("a", 1)]), flag_set=_EvilInt(1)))
    _refuses(lambda: m.rb_erase(None, _EvilInt(0x30)))
    _refuses(lambda: m.rb_erase(_Evil(), 0x30))
    _refuses(lambda: m.destroy_flush_job_info({_EvilStr("strings"): []}))
    cache = m.Cache(entries=[("a", 1)])
    del cache.index
    _refuses(lambda: m.dispose(cache, flag_set=True))

def test_well_formed_unchanged():
    assert m.depth_limit(16) == 8
    assert m.rb_erase({"id": 1, "right": {"id": 2}}, 0x30) == [2, 1]
    assert m.destroy_flush_job_info(
        {"strings": ["a"], "maps": [], "vector_len": 1}) == [
        "destroy_vector_element:0", "dispose_string:a", "delete_0x340"]
