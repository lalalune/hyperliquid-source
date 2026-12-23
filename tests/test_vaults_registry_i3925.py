"""Tests for tools/vaults_registry_i3925.py duplicate/partial-write guards."""

import json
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



def test_refusals_do_not_render_refused_values():
    class Boom:
        calls = 0

        def __repr__(self):
            Boom.calls += 1
            raise RuntimeError("repr exploded")

        def __hash__(self):
            return 1

    boom = Boom()
    cases = [
        lambda: vreg.replace_windows([boom]),
        lambda: vreg.replace_windows([{"id": boom}]),
        lambda: vreg.replace_windows([{"id": "a", boom: 1}]),
        lambda: vreg.replace_windows([{"id": "a", "v": boom}]),
        lambda: vreg.replace_windows([{"id": "a"}], evidence={boom: "0" * 64}),
        lambda: vreg.replace_windows([{"id": "a"}], evidence={"p": boom}),
        lambda: vreg._contained(boom, "shard"),
    ]
    for refuse in cases:
        try:
            refuse()
        except ValueError:
            pass
        else:
            raise AssertionError("refusal did not raise ValueError")
    assert Boom.calls == 0
    # Ordinary refused values still refuse the same way.
    for refuse in (lambda: vreg.replace_windows([42]),
                   lambda: vreg.replace_windows([{"id": " a "}])):
        try:
            refuse()
        except ValueError:
            pass
        else:
            raise AssertionError("refusal did not raise ValueError")


def main():
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_")]
    for name, fn in tests:
        fn()
        print("ok %s" % name)
    print("ALL TESTS PASSED")


if __name__ == "__main__":
    main()
