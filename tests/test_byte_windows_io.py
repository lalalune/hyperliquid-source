"""Tests for tools/byte_windows_io.py registry replacement."""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from byte_windows_io import replace_windows  # noqa: E402


def _registry(root):
    research = Path(root) / "research"
    research.mkdir()
    shard = {"schema_version": 1, "windows": [{"id": "a", "v": 1}]}
    index = {"shards": ["research/shard.json"],
             "windows": [{"id": "b", "v": 1}]}
    (research / "shard.json").write_text(json.dumps(shard) + "\n")
    (research / "byte-windows.json").write_text(json.dumps(index) + "\n")
    return research


def test_missing_id_leaves_registry_untouched():
    with tempfile.TemporaryDirectory() as root:
        research = _registry(root)
        before = {p.name: p.read_bytes() for p in research.iterdir()}
        try:
            replace_windows(root, {"a": {"id": "a", "v": 2},
                                   "missing": {"id": "missing", "v": 2}})
        except KeyError:
            pass
        else:
            raise AssertionError("missing window id did not raise")
        after = {p.name: p.read_bytes() for p in research.iterdir()}
        assert after == before


def test_replace_in_shard_and_index():
    with tempfile.TemporaryDirectory() as root:
        research = _registry(root)
        replace_windows(root, {"a": {"id": "a", "v": 2},
                               "b": {"id": "b", "v": 3}})
        shard = json.loads((research / "shard.json").read_text())
        index = json.loads((research / "byte-windows.json").read_text())
        assert shard["windows"] == [{"id": "a", "v": 2}]
        assert index["windows"] == [{"id": "b", "v": 3}]
