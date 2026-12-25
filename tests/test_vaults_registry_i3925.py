"""Tests for tools/vaults_registry_i3925.py duplicate/partial-write guards."""

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import vaults_registry_i3925 as vreg  # noqa: E402

SHARD = "research/byte-windows/fp-vaults.json"


def _setup(root, inline=(), sharded=()):
    (root / "research" / "byte-windows").mkdir(parents=True)
    index = {"schema_version": 1, "shards": [SHARD],
             "windows": list(inline), "evidence_sha256": {}}
    (root / "research" / "byte-windows.json").write_text(json.dumps(index))
    (root / SHARD).write_text(json.dumps(
        {"schema_version": 1, "windows": list(sharded)}))
    vreg.ROOT = root


def _shard_windows(root):
    return json.loads((root / SHARD).read_text())["windows"]


def _inline_windows(root):
    return json.loads(
        (root / "research" / "byte-windows.json").read_text())["windows"]


def test_duplicate_fresh_ids_are_refused_before_writing():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root)
        try:
            vreg.upsert_windows([{"id": "a", "v": 1}, {"id": "a", "v": 2}])
        except ValueError:
            pass
        else:
            raise AssertionError("duplicate fresh id accepted")
        assert _shard_windows(root) == []


def test_replace_unknown_id_leaves_shards_unchanged():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, sharded=[{"id": "a", "v": 1}])
        before = (root / SHARD).read_bytes()
        try:
            vreg.replace_windows([{"id": "a", "v": 2}, {"id": "missing"}])
        except KeyError:
            pass
        else:
            raise AssertionError("unknown id accepted")
        assert (root / SHARD).read_bytes() == before


def test_replace_updates_inline_and_shard_copies():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, inline=[{"id": "a", "v": 1}],
               sharded=[{"id": "a", "v": 1}])
        vreg.replace_windows([{"id": "a", "v": 2}])
        assert _inline_windows(root) == [{"id": "a", "v": 2}]
        assert _shard_windows(root) == [{"id": "a", "v": 2}]


def test_upsert_to_unlisted_shard_is_refused_before_replacing():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, sharded=[{"id": "a", "v": 1}])
        (root / "research" / "byte-windows" / "other.json").write_text(
            json.dumps({"schema_version": 1, "windows": []}))
        try:
            vreg.upsert_windows(
                [{"id": "a", "v": 2}, {"id": "b", "v": 1}],
                shard="research/byte-windows/other.json")
        except ValueError:
            pass
        else:
            raise AssertionError("unlisted shard accepted")
        assert _shard_windows(root) == [{"id": "a", "v": 1}]


def test_upsert_is_idempotent():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root)
        assert vreg.upsert_windows([{"id": "a", "v": 1}]) == (0, 1)
        assert vreg.upsert_windows([{"id": "a", "v": 1}]) == (1, 0)
        assert _shard_windows(root) == [{"id": "a", "v": 1}]

def test_overlaps_refuses_empty_or_inverted_window():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, inline=[
            {"id": "wide", "target": "node115", "start": 0, "end": 100},
            {"id": "empty", "target": "node115", "start": 50, "end": 50},
        ])
        try:
            vreg.overlaps()
        except ValueError:
            pass
        else:
            raise AssertionError("empty window reported as an overlap")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, inline=[
            {"id": "wide", "target": "node115", "start": 0, "end": 100},
            {"id": "real", "target": "node115", "start": 50, "end": 60},
        ])
        assert vreg.overlaps() == [((0, 100, "wide"), (50, 60, "real"))]


def test_overlaps_reports_every_nested_pair():
    # Three mutually overlapping windows have three overlapping
    # pairs; a sweep that only compares against the
    # furthest-reaching window drops the mid/inner pair.
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, inline=[
            {"id": "wide", "target": "node115", "start": 0, "end": 100},
            {"id": "mid", "target": "node115", "start": 10, "end": 90},
            {"id": "inner", "target": "node115", "start": 20, "end": 30},
            {"id": "after", "target": "node115", "start": 100, "end": 110},
        ])
        assert vreg.overlaps() == [
            ((0, 100, "wide"), (10, 90, "mid")),
            ((0, 100, "wide"), (20, 30, "inner")),
            ((10, 90, "mid"), (20, 30, "inner")),
        ]


def test_unknown_argument_is_not_a_clean_overlap_report():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _setup(root, inline=[
            {"id": "wide", "target": "node115", "start": 0, "end": 100},
            {"id": "real", "target": "node115", "start": 50, "end": 60},
        ])
        # A typo'd flag (and no flag) must fail, not exit 0 silently
        # while the registry above does contain an overlap.
        assert vreg.main(["--overlap"]) == 2
        assert vreg.main([]) == 2
        assert vreg.main(["--overlaps", "extra"]) == 2
        assert vreg.main(["--overlaps"]) == 1


def test_duplicate_shard_spellings_are_refused():
    # A respelled, symlinked or hardlinked repeat of the one shard
    # is the same file listed twice: load() would materialize its
    # windows twice. Each spelling must refuse before any write.
    variants = ["research/byte-windows/../byte-windows/fp-vaults.json",
                "research/byte-windows/link.json",
                "research/byte-windows/hard.json"]
    for variant in variants:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _setup(root, sharded=[{"id": "a", "v": 1}])
            (root / "research" / "byte-windows" / "link.json").symlink_to(
                "fp-vaults.json")
            os.link(root / SHARD,
                    root / "research" / "byte-windows" / "hard.json")
            index = {"schema_version": 1, "shards": [SHARD, variant],
                     "windows": [], "evidence_sha256": {}}
            (root / "research" / "byte-windows.json").write_text(
                json.dumps(index))
            try:
                vreg.replace_windows([{"id": "a", "v": 2}])
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "duplicate shard spelling accepted: %s" % variant)
            assert _shard_windows(root) == [{"id": "a", "v": 1}]


def main():
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_")]
    for name, fn in tests:
        fn()
        print("ok %s" % name)
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
