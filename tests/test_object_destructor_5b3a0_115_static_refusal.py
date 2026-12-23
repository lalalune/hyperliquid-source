"""object_destructor_5b3a0_115 static refusal.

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

from object_destructor_5b3a0_115 import (  # noqa: E402
    HELPER_RELEASE, MEMBER_CALL, PLT_DELETE, PLT_MEMSET,
    SUB_CLEAR, Holder, destruct)

def test_bad_values_refuse_statically():
    _refuses(lambda: destruct(
        Holder(sub_buf_begin=0x1088), inline_base=_Evil()))
    _refuses(lambda: destruct(
        Holder(sub_buf_begin=0x1088), inline_base=_EvilInt(0x1000)))
    _refuses(lambda: destruct(
        Holder(buf_count=_EvilStr("1"), sub_buf_begin=0x1088)))
    _refuses(lambda: destruct(
        Holder(buf_begin=_Evil(), sub_buf_begin=0x1088)))
    holder = Holder(sub_buf_begin=0x1088)
    del holder.member_160
    _refuses(lambda: destruct(holder))

def test_well_formed_unchanged():
    assert destruct(Holder(sub_buf_begin=0x1088),
                    inline_base=0x1000) == [
        ("call", MEMBER_CALL, "+0x110"),
        ("memset", PLT_MEMSET, None, 0),
        ("zero", "+0xf0"),
        ("zero", "+0xe8"),
        ("free_buffer", PLT_DELETE, None, 0),
        ("call", SUB_CLEAR, "+0x58")]
    trace = destruct(Holder(member_160="m", nodes=["n1"],
                            sub_buf_begin=0x1088),
                     inline_base=0x1000)
    assert trace[0] == ("release", HELPER_RELEASE, "+0x160")
