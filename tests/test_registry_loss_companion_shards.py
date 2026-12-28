"""The companion data-windows registry is an index with its own shards.

The live research/data-windows.json lists hundreds of shard files under
research/data-windows/, each holding data_windows rows, and
byte_progress.load_registry expands them. registry_loss used to refuse a
companion that listed shards at all ("only the registry index may list
shards"), so the loss guard failed on every current revision; reading
only the companion's inline rows would also leave every sharded data
window outside the merge-loss check.
"""
import importlib.util
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "registry_loss", ROOT / "tools/registry_loss.py")
rl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rl)


class CompanionShards(unittest.TestCase):
    def registries(self):
        top = {"windows": [{"id": "code", "target": "node115",
                            "start": 1, "end": 2}],
               "shards": ["research/byte-windows/s1.json"]}
        byte_shard = {"windows": [{"id": "sharded-code", "target": "node115",
                                   "start": 4, "end": 8}]}
        companion = {"data_windows": [{"id": "inline-data",
                                       "target": "node115",
                                       "address": 16, "size": 16}],
                     "shards": ["research/data-windows/d1.json"]}
        data_shard = {"windows": [],
                      "data_windows": [{"id": "sharded-data",
                                        "target": "node115",
                                        "address": 48, "size": 16}]}
        return {rl.REG: top,
                "research/byte-windows/s1.json": byte_shard,
                rl.DATA_REG: companion,
                "research/data-windows/d1.json": data_shard}

    def test_companion_shards_are_read(self):
        registries = self.registries()
        with mock.patch.object(
                rl, "load", side_effect=lambda rev, path: registries[path]):
            rows = rl.windows("HEAD")
        self.assertEqual(set(rows),
                         {"code", "sharded-code", "inline-data",
                          "sharded-data"})
        self.assertEqual((rows["sharded-data"]["start"],
                          rows["sharded-data"]["end"]), (48, 64))

    def test_case_variant_shards_across_indexes_are_both_read(self):
        # Git paths are case-sensitive: the companion's s1.json is a
        # different blob from the index's S1.json, so both shards'
        # windows belong in the loss check.
        registries = {
            rl.REG: {"windows": [],
                     "shards": ["research/byte-windows/S1.json"]},
            "research/byte-windows/S1.json": {"windows": [
                {"id": "upper", "target": "node115", "start": 1, "end": 2}]},
            rl.DATA_REG: {"windows": [],
                          "shards": ["research/byte-windows/s1.json"]},
            "research/byte-windows/s1.json": {"windows": [
                {"id": "lower", "target": "node115", "start": 4, "end": 8}]},
        }
        with mock.patch.object(
                rl, "load", side_effect=lambda rev, path: registries[path]):
            rows = rl.windows("HEAD")
        self.assertEqual(set(rows), {"upper", "lower"})

    def test_missing_companion_shard_is_named(self):
        registries = self.registries()
        registries["research/data-windows/d1.json"] = None
        with mock.patch.object(
                rl, "load", side_effect=lambda rev, path: registries[path]):
            with self.assertRaisesRegex(
                    SystemExit, "listed shard missing.*data-windows/d1"):
                rl.windows("HEAD")

    def test_file_loss_skips_data_registry_shards_only(self):
        base = {"research/data-windows.json": "1",
                "research/data-windows/d1.json": "1",
                "research/data-windows-notes.md": "1",
                "research/data-windows2/x.json": "1"}
        ours = {path: "2" for path in base}
        self.assertEqual(
            rl.file_loss(base, [ours], dict(base)),
            ["research/data-windows-notes.md",
             "research/data-windows2/x.json"])


if __name__ == "__main__":
    unittest.main()
