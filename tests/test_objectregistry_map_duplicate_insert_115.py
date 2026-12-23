import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import objectregistry_lifecycle_115 as m


def test_duplicate_insert_returns_existing_node_without_growing_map():
    registry = m.ObjectRegistry()
    first_cb = m.ControlBlock(0)
    second_cb = m.ControlBlock(0)
    first = registry.map.insert("MockEnv", m.WeakPtr(object(), first_cb))
    second = registry.map.insert("MockEnv", m.WeakPtr(object(), second_cb))
    assert second is first
    assert registry.map.count == 1
    assert list(registry.map.nodes) == ["MockEnv"]
    assert registry.map.root is first
    assert first.right is None and first.left is None
    # The duplicate weak_ptr was not adopted by the map.
    assert second_cb.weak == 1
    events = []
    registry.map.destroy(events)
    assert events == [
        "release weak MockEnv",
        "destroy key MockEnv",
        "delete node MockEnv",
    ]


def test_distinct_keys_still_insert():
    registry = m.ObjectRegistry()
    for key in ("b", "a", "c"):
        registry.map.insert(key, m.WeakPtr(object(), m.ControlBlock(0)))
    assert registry.map.count == 3
    assert sorted(registry.map.nodes) == ["a", "b", "c"]
