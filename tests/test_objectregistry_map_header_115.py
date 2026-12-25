"""Regression: RegistryMap RB header leftmost/rightmost anchors."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import objectregistry_lifecycle_115 as m


def test_header_anchors_track_min_and_max():
    rmap = m.RegistryMap()
    assert rmap.leftmost is rmap and rmap.rightmost is rmap
    for key in ("m", "a", "z", "b", "y"):
        rmap.insert(key, None)
    assert rmap.leftmost.key == "a"
    assert rmap.rightmost.key == "z"
    # Duplicate insert changes nothing.
    rmap.insert("a", None)
    assert rmap.leftmost.key == "a" and rmap.count == 5
    events = []
    rmap.destroy(events)
    assert rmap.leftmost is rmap and rmap.rightmost is rmap
    assert rmap.root is None and rmap.count == 0
