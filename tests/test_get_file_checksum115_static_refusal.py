"""get_file_checksum115 static refusal.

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


from get_file_checksum115 import get_file_checksum  # noqa: E402

NULL_WRITER = {"checksum_generator": None}
GEN_WRITER = {"checksum_generator": {"name": "FileChecksumGenCrc32c"}}

def test_bad_values_refuse_statically():
    _refuses(lambda: get_file_checksum(_Evil()))
    _refuses(lambda: get_file_checksum({"checksum_generator": _Evil()}))
    _refuses(lambda: get_file_checksum(
        NULL_WRITER, gen_throws=_EvilInt(1)))
    _refuses(lambda: get_file_checksum(
        NULL_WRITER, gen_checksum=_EvilStr("a")))
    _refuses(lambda: get_file_checksum(
        GEN_WRITER, gen_checksum=_EvilStr("a")))
    _refuses(lambda: get_file_checksum(
        NULL_WRITER, canary_ok=_EvilInt(1)))

def test_well_formed_unchanged():
    assert get_file_checksum(NULL_WRITER) == {"checksum": ""}
    assert get_file_checksum(
        GEN_WRITER, gen_checksum="deadbeef") == {"checksum": "deadbeef"}
