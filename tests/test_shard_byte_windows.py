import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "shard_byte_windows", ROOT / "tools/shard_byte_windows.py")
sbw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbw)
byte_progress = sbw.byte_progress


def window(wid, component="core", **extra):
    return {"id": wid, "component": component, **extra}


class ShardByteWindows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "repo"

    def write_registry(self, windows, root=None, **extra):
        root = root or self.root
        (root / "research").mkdir(parents=True, exist_ok=True)
        registry = {"schema_version": 1, "windows": windows, **extra}
        (root / "research/byte-windows.json").write_text(json.dumps(registry))
        return registry

    def snapshot(self, root=None):
        root = root or self.root
        return {str(path.relative_to(root)): path.read_bytes()
                for path in sorted(root.rglob("*")) if path.is_file() and not path.is_symlink()}

    def assert_refused_unchanged(self, root=None, **kwargs):
        root = root or self.root
        before = self.snapshot(root)
        with self.assertRaises(ValueError):
            sbw.shard_registry(root, **kwargs)
        self.assertEqual(self.snapshot(root), before)

    def test_valid_registry_shards_and_round_trips(self):
        rows = [window("a"), window("b", "net"),
                window("c", dependency="rust-std", pad="y" * 200000),
                window("d", dependency="zstandard")]
        self.write_registry(rows, scope="node115",
                            data_windows=[{"id": "data", "address": 16, "size": 8}])
        summary = sbw.shard_registry(self.root)
        self.assertEqual(summary["total_windows"], 4)
        self.assertEqual(summary["shards"], [
            "research/byte-windows/fp-core.json",
            "research/byte-windows/fp-net.json",
            "research/byte-windows/dep-rust-std.json",
            "research/byte-windows/dep-other.json",
        ])
        registry = byte_progress.load_registry(self.root)
        self.assertEqual({row["id"] for row in registry["windows"]},
                         {"a", "b", "c", "d"})
        self.assertEqual([row["id"] for row in registry["data_windows"]], ["data"])
        self.assertEqual(registry["scope"], "node115")
        # Re-sharding the sharded registry is a stable no-op layout.
        again = sbw.shard_registry(self.root)
        self.assertEqual(again["shards"], summary["shards"])
        self.assertEqual({row["id"] for row in
                          byte_progress.load_registry(self.root)["windows"]},
                         {"a", "b", "c", "d"})

    def test_chunked_group_and_stale_shard_removed_after_index(self):
        rows = [window(f"a{i}", "a", pad="y" * 300) for i in range(4)]
        self.write_registry(rows)
        shard_dir = self.root / "research/byte-windows"
        shard_dir.mkdir(parents=True)
        (shard_dir / "fp-stale.json").write_text("{}")
        summary = sbw.shard_registry(self.root, max_shard_bytes=700)
        self.assertEqual(len(summary["shards"]), 4)
        self.assertTrue(all(name.endswith(f"-0{i}.json")
                            for i, name in enumerate(summary["shards"], 1)))
        self.assertFalse((shard_dir / "fp-stale.json").exists())
        for name in summary["shards"]:
            self.assertLessEqual((self.root / name).stat().st_size, 700)

    def test_index_failure_keeps_stale_shard_the_old_index_names(self):
        self.write_registry([window("a")])
        shard_dir = self.root / "research/byte-windows"
        shard_dir.mkdir(parents=True)
        stale = shard_dir / "fp-stale.json"
        stale.write_text("{}")
        real_write = Path.write_text

        def fail_index(self_path, *args, **kwargs):
            if self_path.name == "byte-windows.json":
                raise OSError("index write failed")
            return real_write(self_path, *args, **kwargs)

        with mock.patch.object(Path, "write_text", fail_index):
            with self.assertRaises(OSError):
                sbw.shard_registry(self.root)
        self.assertTrue(stale.exists())

    def test_chunk_name_collision_refused_unchanged(self):
        rows = [window(f"a{i}", "a", pad="y" * 300) for i in range(4)]
        rows.append(window("b", "a-01"))
        self.write_registry(rows)
        self.assert_refused_unchanged(max_shard_bytes=700)

    def test_dep_other_collision_refused_unchanged(self):
        self.write_registry([
            window("big", dependency="other", pad="y" * 200000),
            window("tiny", dependency="zstandard"),
        ])
        self.assert_refused_unchanged()

    def test_case_folded_name_collision_refused_unchanged(self):
        self.write_registry([window("a", "Core"), window("b", "core")])
        self.assert_refused_unchanged()

    def test_path_unsafe_group_names_refused_unchanged(self):
        for label, rows in [
                ("component-slash", [window("a", "zzz/nope")]),
                ("component-escape", [window("a", "/../../../../outside")]),
                ("component-backslash", [window("a", "a\\b")]),
                ("component-empty", [window("a", "")]),
                ("component-int", [window("a", 3), window("b")]),
                ("dependency-slash",
                 [window("a", dependency="/../../../../outside", pad="y" * 200000)]),
                ("dependency-list", [window("a", dependency=["rust-std"])]),
                ("component-too-long", [window("a", "x" * 300)]),
        ]:
            with self.subTest(label=label):
                root = self.base / label
                self.write_registry(rows, root=root)
                # A pre-existing intermediate directory is what let the
                # slash spellings resolve outside the shard directory.
                (root / "research/byte-windows/fp-").mkdir(parents=True)
                (root / "research/byte-windows/dep-").mkdir(parents=True)
                self.assert_refused_unchanged(root=root)
                self.assertFalse((self.base / "outside.json").exists())

    def test_surrogate_and_subclass_group_names_refused(self):
        # A lone surrogate reaches _group_name via a JSON escape and
        # cannot be encoded into a shard filename; it must be refused
        # as not shard-safe, not blow up later as UnicodeEncodeError.
        for label, rows in [
                ("component-surrogate", [window("a", "bad\ud800name")]),
                ("dependency-surrogate",
                 [window("a", dependency="bad\udfffname", pad="y" * 200000)]),
        ]:
            with self.subTest(label=label):
                root = self.base / label
                self.write_registry(rows, root=root)
                before = self.snapshot(root)
                with self.assertRaises(ValueError) as caught:
                    sbw.shard_registry(root)
                self.assertIs(type(caught.exception), ValueError)
                self.assertIn("shard-safe", str(caught.exception))
                self.assertEqual(self.snapshot(root), before)

        class LyingStr(str):
            def __contains__(self, item):
                return False

        with self.assertRaises(ValueError):
            sbw._group_name("component", LyingStr("zzz/nope"))
        self.assertEqual(sbw._group_name("component", "core"), "core")

    def test_malformed_rows_refused_unchanged(self):
        for label, rows in [
                ("non-object", ["x"]),
                ("missing-component", [{"id": "a"}]),
        ]:
            with self.subTest(label=label):
                root = self.base / label
                self.write_registry(rows, root=root)
                self.assert_refused_unchanged(root=root)

    def test_symlinked_shard_target_refused_and_outside_untouched(self):
        self.write_registry([window("a")])
        shard_dir = self.root / "research/byte-windows"
        shard_dir.mkdir(parents=True)
        outside = self.base / "victim.json"
        outside.write_text("ORIGINAL")
        (shard_dir / "fp-core.json").symlink_to(outside)
        with self.assertRaises(ValueError):
            sbw.shard_registry(self.root)
        self.assertEqual(outside.read_text(), "ORIGINAL")

    def test_directory_shard_target_refused_unchanged(self):
        self.write_registry([window("a")])
        (self.root / "research/byte-windows/fp-core.json").mkdir(parents=True)
        self.assert_refused_unchanged()

    def test_stale_directory_is_left_alone(self):
        self.write_registry([window("a")])
        stale = self.root / "research/byte-windows/stale.json"
        stale.mkdir(parents=True)
        summary = sbw.shard_registry(self.root)
        self.assertEqual(summary["shards"], ["research/byte-windows/fp-core.json"])
        self.assertTrue(stale.is_dir())

    def test_shard_dir_escape_refused_and_outside_untouched(self):
        self.write_registry([window("a")])
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "keep.json").write_text("{}")
        with self.assertRaises(ValueError):
            sbw.shard_registry(self.root, shard_dir_rel="../elsewhere")
        self.assertEqual((elsewhere / "keep.json").read_text(), "{}")
        self.assertFalse((elsewhere / "fp-core.json").exists())

    def test_shard_dir_over_index_refused_unchanged(self):
        self.write_registry([window("a")])
        (self.root / "research/data-windows.json").write_text("{}")
        self.assert_refused_unchanged(shard_dir_rel="research")
        self.assert_refused_unchanged(shard_dir_rel=".")

    def test_oversize_single_window_refused_unchanged(self):
        self.write_registry([window("a", pad="y" * 5000)])
        self.assert_refused_unchanged(max_shard_bytes=1000)

    def test_invalid_cap_refused_unchanged(self):
        self.write_registry([window("a")])
        for cap in (0, -1, True, "1024"):
            with self.subTest(cap=cap):
                self.assert_refused_unchanged(max_shard_bytes=cap)

    def test_empty_registry_shards_to_empty_index(self):
        self.write_registry([], scope="node115")
        shard_dir = self.root / "research/byte-windows"
        shard_dir.mkdir(parents=True)
        (shard_dir / "fp-stale.json").write_text("{}")
        summary = sbw.shard_registry(self.root)
        self.assertEqual((summary["shard_count"], summary["total_windows"]), (0, 0))
        self.assertFalse((shard_dir / "fp-stale.json").exists())
        registry = byte_progress.load_registry(self.root)
        self.assertEqual(registry["windows"], [])
        self.assertEqual(registry["scope"], "node115")



import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("shard_byte_windows", _Path(__file__).resolve().parents[1] / "tools" / "shard_byte_windows.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class RequireExactTests(_ut.TestCase):
    def test_require_exact_bool_condition_and_str_message(self):
        for ok, message in ((1, "x"), ("false", "x"), ([1], "x"), (True, 123), (False, None)):
            with self.assertRaisesRegex(ValueError, "exact bool condition and str message"):
                TOOL_MOD._require(ok, message)
        self.assertIsNone(TOOL_MOD._require(True, "checked fact"))
        with self.assertRaisesRegex(ValueError, "checked fact"):
            TOOL_MOD._require(False, "checked fact")


class ExplodingReprGroupNameTest(_ut.TestCase):
    def test_exploding_repr_str_subclass_refused_with_valueerror(self):
        class Boom(str):
            def __repr__(self):
                raise RuntimeError("boom")
        with self.assertRaises(ValueError):
            TOOL_MOD._group_name("component", Boom("core"))
        self.assertEqual(TOOL_MOD._group_name("component", "core"), "core")


if __name__ == "__main__":
    unittest.main()
