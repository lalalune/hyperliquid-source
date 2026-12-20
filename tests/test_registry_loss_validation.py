import importlib.util, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("registry_loss", ROOT / "tools/registry_loss.py")
rl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rl)


def windows(registries):
    with mock.patch.object(rl, "load", side_effect=lambda rev, path: registries.get(path)):
        return rl.windows("HEAD")


class RegistryLossValidation(unittest.TestCase):
    def refused(self, registries):
        with self.assertRaises(SystemExit):
            windows(registries)

    def test_duplicate_ids_are_not_silently_overwritten(self):
        # Within one file, across index/shard, and across index/companion:
        # each used to keep only the last row, so the loss guard itself
        # dropped a record and a merge losing one copy reported no loss.
        self.refused({rl.REG: {"windows": [{"id": "a", "v": 1}, {"id": "a", "v": 2}]}})
        self.refused({rl.REG: {"windows": [{"id": "a"}], "shards": ["s.json"]},
                      "s.json": {"windows": [{"id": "a"}]}})
        self.refused({rl.REG: {"windows": [{"id": "a"}]},
                      rl.DATA_REG: {"data_windows": [{"id": "a", "address": 0, "size": 1}]}})
        self.refused({rl.REG: {"windows": [], "data_windows": [
            {"id": "d", "address": 0, "size": 1}, {"id": "d", "address": 8, "size": 1}]}})

    def test_registry_shape_matches_the_reader_contract(self):
        self.refused({rl.REG: [{"id": "a"}]})
        self.refused({rl.REG: {"windows": {"a": {"id": "a"}}}})
        self.refused({rl.REG: {"data_windows": {"d": {}}}})
        self.refused({rl.REG: {"windows": [], "shards": "s.json"}})
        self.refused({rl.REG: {"windows": [], "shards": [7]}})
        self.refused({rl.REG: {"schema_version": 2, "windows": []}})
        self.refused({rl.REG: {"schema_version": True, "windows": []}})
        self.refused({rl.REG: {"windows": [], "shards": ["s.json"]},
                      "s.json": {"data_windows": []}})
        self.refused({rl.REG: {"windows": []}, rl.DATA_REG: ["not", "an", "object"]})
        # A nested shard list was silently ignored, leaving its windows
        # outside the guard.
        self.refused({rl.REG: {"windows": [], "shards": ["s.json"]},
                      "s.json": {"windows": [], "shards": ["t.json"]}})

    def test_shard_paths_are_contained_and_unique(self):
        for shard in ("../outside.json", "/abs.json", "a/../../x.json", "",
                      rl.DATA_REG, "a\\b.json", "C:/x.json"):
            self.refused({rl.REG: {"windows": [], "shards": [shard]},
                          shard: {"windows": [{"id": "x"}]}})
        self.refused({rl.REG: {"windows": [], "shards": [rl.REG]}})
        self.refused({rl.REG: {"windows": [], "shards": ["s.json", "s.json"]},
                      "s.json": {"windows": [{"id": "a"}]}})
        self.refused({rl.REG: {"windows": [], "shards": ["S.json", "s.json"]},
                      "S.json": {"windows": []}, "s.json": {"windows": []}})

    def test_window_rows_need_string_ids(self):
        for row in ({"v": 1}, {"id": 7}, {"id": ["a"]}, {"id": ""}, "a", None):
            self.refused({rl.REG: {"windows": [row]}})

    def test_data_window_extents_are_validated(self):
        for row in ({"id": "d", "address": True, "size": 4},
                    {"id": "d", "address": 16, "size": -4},
                    {"id": "d", "address": 16, "size": 0},
                    {"id": "d", "address": "16", "size": 4},
                    {"id": "d", "size": 4},
                    {"id": "d", "address": 16},
                    {"id": "d", "address": 16, "size": 4, "start": 0}):
            self.refused({rl.REG: {"windows": []}, rl.DATA_REG: {"data_windows": [row]}})

    def test_duplicate_json_keys_and_malformed_json_are_refused(self):
        class Result:
            returncode = 0
            stdout = b'{"windows": [{"id": "a"}], "windows": [{"id": "b"}]}'
        with mock.patch.object(rl.subprocess, "run", return_value=Result()):
            with self.assertRaises(SystemExit):
                rl.load("HEAD", rl.REG)
        Result.stdout = b"{oops"
        with mock.patch.object(rl.subprocess, "run", return_value=Result()):
            with self.assertRaises(SystemExit):
                rl.load("HEAD", rl.REG)
        Result.returncode = 1
        with mock.patch.object(rl.subprocess, "run", return_value=Result()):
            self.assertIsNone(rl.load("HEAD", rl.DATA_REG))

    def test_valid_registries_load_unchanged(self):
        # Schema-less legacy index, schema-1 shard, companion data rows:
        # exactly the rows (and synthesized extents) the old loader built.
        rows = windows({
            rl.REG: {"windows": [{"id": "code", "target": "node115", "start": 1, "end": 2}],
                     "shards": ["research/byte-windows/fp-core.json"]},
            "research/byte-windows/fp-core.json": {
                "schema_version": 1, "windows": [{"id": "shard-code"}],
                "data_windows": [{"id": "shard-data", "address": 48, "size": 16}]},
            rl.DATA_REG: {"schema_version": 1,
                          "data_windows": [{"id": "data", "address": 16, "size": 16}]},
        })
        self.assertEqual(rows, {
            "code": {"id": "code", "target": "node115", "start": 1, "end": 2},
            "data": {"id": "data", "address": 16, "size": 16, "start": 16, "end": 32},
            "shard-code": {"id": "shard-code"},
            "shard-data": {"id": "shard-data", "address": 48, "size": 16,
                           "start": 48, "end": 64},
        })
        # No companion, no shards, empty registry: still a clean empty map.
        self.assertEqual(windows({rl.REG: {"schema_version": 1, "windows": []}}), {})



class ExactRegistryLossSpellingsTest(unittest.TestCase):
    def test_registry_shapes_require_exact_types(self):
        class Text(str): pass
        class Rows(list): pass
        class Map(dict): pass
        for registries in (
                {rl.REG: Map(windows=[])},
                {rl.REG: {"windows": Rows()}},
                {rl.REG: {"windows": [], "shards": [Text("research/s.json")]}},
                {rl.REG: {"windows": [{"id": Text("a")}]}},
                {rl.REG: {"windows": [Map(id="a")]}}):
            with self.subTest(registries=str(registries)[:60]):
                with self.assertRaises(SystemExit):
                    windows(registries)
        self.assertEqual(windows({rl.REG: {"windows": [{"id": "a"}]}}),
                         {"a": {"id": "a"}})

if __name__ == "__main__":
    unittest.main()
