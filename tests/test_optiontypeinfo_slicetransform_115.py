import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "optiontypeinfo_slicetransform_115",
    Path(__file__).resolve().parents[1] / "tools" / "optiontypeinfo_slicetransform_115.py")
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def test_copy_of_built_record_keeps_manager_and_invoker():
    record = mod.build_record(offset=8, verification=3, flags=1)
    out = {"+0x18": 0xDEAD, "+0x20": 0xBEEF}
    mod.copy_record(out, record)
    assert out["+0x18"] == mod.MANAGER
    assert out["+0x20"] == mod.INVOKER
    assert out["+0x08"]["manager"] == mod.MANAGER
    assert out["+0x08"]["invoker"] == mod.INVOKER
    assert out["+0x00"] == 8
    assert out["+0xac"] == 3
    assert out["+0xb0"] == 1 | 0x400


def test_copy_round_trips_and_clears_stale_empty_members():
    record = mod.build_record(offset=0, verification=0, flags=0)
    once = {}
    mod.copy_record(once, record)
    twice = {"+0x38": 0xDEAD, "+0x40": 0xBEEF}
    mod.copy_record(twice, once)
    assert twice["+0x18"] == mod.MANAGER
    assert twice["+0x20"] == mod.INVOKER
    # An empty (null-manager) member overwrites a stale pair with 0.
    assert twice["+0x38"] == 0
    assert twice["+0x40"] == 0
