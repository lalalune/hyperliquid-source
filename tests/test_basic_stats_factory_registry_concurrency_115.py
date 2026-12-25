"""Regression: the registry creator sizes shards from the machine.

Creator 0x6071ba0 calls ctor 0x6071a00 (0x6071bda), the same ctor the
host calls directly (0x6077b74). The ctor calls the shard store
(0x6071a85), which calls hardware_concurrency() itself (0x60716ed).
So the shard count cannot depend on which path built the object.

Run directly: python3 tests/test_basic_stats_factory_concurrency_115.py
Set HL_ROOT to test another checkout.
"""

import os
import sys
from pathlib import Path

ROOT = Path(os.environ.get("HL_ROOT", Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(ROOT / "tools"))

import basic_stats_factory_115 as model  # noqa: E402

CASES = ((1, 8), (8, 8), (9, 16), (17, 32), (64, 64), (65, 128),
         (0x80000000, 8))


def _register_other():
    model.reset_for_tests()
    model.register_builtin_statistics()
    model._default_library.get().register(
        "Statistics", model.FactoryEntry(model.PatternEntry("Other")))


def test_registry_path_uses_machine_concurrency():
    _register_other()
    try:
        for hw, shards in CASES:
            status, ptr = model.create_by_name("Other", hw)
            assert status == "ok"
            assert ptr.obj.shard_count == shards, (hw, ptr.obj.shard_count)
            assert len(ptr.obj.shards) == shards
            assert ptr.obj.shard_block_size == shards * 0xCE40 + 0x40
    finally:
        model.reset_for_tests()


def test_registry_and_direct_paths_agree():
    _register_other()
    try:
        for hw, _shards in CASES:
            _, direct = model.create_by_name("BasicStatistics", hw)
            _, looked_up = model.create_by_name("Other", hw)
            assert direct.obj.shard_bits == looked_up.obj.shard_bits, hw
    finally:
        model.reset_for_tests()


def test_creator_replaces_old_occupant_at_given_concurrency():
    entry = model.FactoryEntry(model.PatternEntry("Other"))
    slot = model._Slot()
    first = entry.create(slot)
    assert first.shard_count == 8
    second = entry.create(slot, 64)
    assert slot.get() is second and second.shard_count == 64
    assert first.destroyed and not second.destroyed


if __name__ == "__main__":
    for name, func in sorted(globals().items()):
        if name.startswith("test_") and callable(func):
            func()
            print("ok - " + name)
    print("ALL TESTS PASSED")
