"""Tests for tools/shard_byte_windows.py planning/collision guards."""

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from shard_byte_windows import shard_registry  # noqa: E402


def _setup(root, windows, shards=None):
    (root / "research" / "byte-windows").mkdir(parents=True)
    index = {"schema_version": 1, "windows": windows,
             "evidence_sha256": {}}
    if shards is not None:
        index["shards"] = shards
    (root / "research" / "byte-windows.json").write_text(json.dumps(index))


def _index_bytes(root):
    return (root / "research" / "byte-windows.json").read_bytes()


def test_dep_other_collision_is_refused_before_writing():
    # A large dependency named "other" and the small-dependency group
    # both plan dep-other.json; the second write used to overwrite the
    # first group's windows and list the file twice in the index.
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, [
            {"id": "big", "dependency": "other", "pad": "x" * 110000},
            {"id": "small", "dependency": "mio"},
        ])
        before = _index_bytes(root)
        try:
            shard_registry(root)
        except ValueError:
            pass
        else:
            raise AssertionError("dep-other collision accepted")
        assert _index_bytes(root) == before
        assert list((root / "research" / "byte-windows").glob("*.json")) == []


def test_chunk_suffix_collision_is_refused():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, [
            {"id": "a1", "component": "a", "pad": "x" * 150},
            {"id": "a2", "component": "a", "pad": "y" * 150},
            {"id": "b", "component": "a-01"},
        ])
        try:
            shard_registry(root, max_shard_bytes=200)
        except ValueError:
            pass
        else:
            raise AssertionError("fp-a-01 collision accepted")
        assert list((root / "research" / "byte-windows").glob("*.json")) == []


def test_unsafe_group_name_is_refused():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, [{"id": "x", "component": "../evil"}])
        try:
            shard_registry(root)
        except ValueError:
            pass
        else:
            raise AssertionError("path-separator component accepted")
        assert not (root / "research" / "evil.json").exists()


def test_stale_cleanup_only_removes_referenced_shards():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, [{"id": "a", "component": "vaults"}],
               shards=["research/byte-windows/old.json"])
        shard_dir = root / "research" / "byte-windows"
        (shard_dir / "old.json").write_text(
            json.dumps({"schema_version": 1, "windows": []}))
        (shard_dir / "keep.json").write_text("{}")
        summary = shard_registry(root)
        assert summary["shards"] == ["research/byte-windows/fp-vaults.json"]
        assert summary["total_windows"] == 1
        assert not (shard_dir / "old.json").exists()
        assert (shard_dir / "keep.json").exists()
        assert (shard_dir / "fp-vaults.json").exists()


def main():
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_")]
    for name, fn in tests:
        fn()
        print("ok %s" % name)
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
