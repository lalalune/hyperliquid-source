"""peer_comparisons static refusal.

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


from peer_comparisons import owned_bodies, validate_overlap  # noqa: E402

def _valid():
    return {
        "registry": "byte-windows",
        "registry_node115_windows": 1,
        "packets": [{
            "work_item": "RE-006-example", "windows": 1, "bytes": 16,
            "already_registered_windows": 1,
            "already_registered_bytes": 16,
            "net_new_windows": 0, "net_new_bytes": 0, "net_new": [],
            "rows": [{"start": "0x10", "end": "0x20", "size": 16,
                      "registered_exact": ["RE-001-example"]}],
        }],
    }

def test_bad_values_refuse_statically():
    data = _valid(); data["registry_node115_windows"] = _Evil()
    _refuses(lambda: validate_overlap(data))
    data = _valid(); data["packets"] = [_Evil()]
    _refuses(lambda: validate_overlap(data))
    data = _valid(); data["packets"] = [{"x": _Evil()}]
    _refuses(lambda: validate_overlap(data))
    data = _valid(); data["packets"][0]["rows"] = [_Evil()]
    _refuses(lambda: validate_overlap(data))
    data = _valid(); data["packets"][0]["rows"][0]["start"] = _Evil()
    _refuses(lambda: validate_overlap(data))
    data = _valid()
    data["packets"][0]["rows"][0]["registered_exact"] = _Evil()
    _refuses(lambda: validate_overlap(data))
    data = _valid()
    data["packets"][0]["rows"][0]["packet_raw_equal"] = _Evil()
    _refuses(lambda: validate_overlap(data))
    data = _valid(); data["packets"][0]["rows"][0]["size"] = _Evil()
    _refuses(lambda: validate_overlap(data))
    _refuses(lambda: owned_bodies(".", _Evil(), registry={"windows": []}))
    _refuses(lambda: owned_bodies(".", _EvilStr(""),
                                  registry={"windows": []}))
    _refuses(lambda: owned_bodies(".", "x", registry={"windows": [_Evil()]}))
    _refuses(lambda: owned_bodies(
        ".", "x", registry={"windows": [{"x": _Evil()}]}))
    _refuses(lambda: owned_bodies(".", "x", registry={"windows": [
        {"id": "x1", "target": "node115", "start": _Evil(), "end": 2}]}))

def test_well_formed_unchanged():
    assert validate_overlap(_valid()) == [
        ("RE-006-example", 0x10, 0x20, ["RE-001-example"])]
    window = {"id": "x1", "target": "node115", "start": 0, "end": 4}
    assert owned_bodies(".", "x", registry={"windows": [window]}) == {
        (0, 4): window}
