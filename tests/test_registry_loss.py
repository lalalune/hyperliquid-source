import importlib.util, unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("registry_loss", ROOT / "tools/registry_loss.py")
rl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rl)


def w(i, v=0):
    return {"id": i, "v": v}


def reg(*ws):
    return {x["id"]: x for x in ws}


class RegistryLoss(unittest.TestCase):
    def setUp(self):
        self.base = reg(w("a"), w("b"), w("c"))
        self.ours = reg(w("a"), w("b", 1), w("c"), w("new-ours"))
        self.theirs = reg(w("a"), w("b"), w("theirs"))

    def test_clean_merge_reports_nothing(self):
        merged = reg(w("a"), w("b", 1), w("new-ours"), w("theirs"))
        self.assertEqual(rl.merge_loss(self.base, [self.ours, self.theirs], merged), ([], []))

    def test_taking_one_side_reports_lost_ids_and_reverted_edits(self):
        lost, reverted = rl.merge_loss(self.base, [self.ours, self.theirs], dict(self.theirs))
        self.assertEqual(lost, ["new-ours"])
        self.assertEqual(reverted, ["b"])

    def test_removal_on_one_side_is_not_a_loss(self):
        merged = reg(w("a"), w("b", 1), w("new-ours"), w("theirs"))
        lost, _ = rl.merge_loss(self.base, [self.ours, self.theirs], merged)
        self.assertNotIn("c", lost)

    def test_two_revision_compare(self):
        self.assertEqual(rl.compare(self.ours, self.theirs), (["c", "new-ours"], ["b"]))

    def test_same_extent_replacement_is_superseded_not_lost(self):
        a = {"id": "old-x", "target": "node115", "start": 16, "end": 32}
        b = {"id": "new-x", "target": "node115", "start": 16, "end": 32}
        c = {"id": "gone", "target": "node115", "start": 48, "end": 64}
        sup, real = rl.superseded(["old-x", "gone"], [{"old-x": a, "gone": c}], {"new-x": b})
        self.assertEqual((sup, real), (["old-x"], ["gone"]))

    def test_incomplete_extent_is_a_real_loss_not_superseded(self):
        # Rows need not carry an extent; an extent-less, partial,
        # bool-bounded or empty span must not match an equally
        # incomplete merged row and hide the loss.
        incomplete = [
            {"id": "lost"},
            {"id": "lost", "target": "node115", "start": 16},
            {"id": "lost", "target": "node115", "start": True, "end": 32},
            {"id": "lost", "target": "node115", "start": 16, "end": 16},
        ]
        for lost in incomplete:
            merged = {**lost, "id": "other"}
            if lost.get("start") is True:
                merged = {"id": "other", "target": "node115", "start": 1, "end": 32}
            sup, real = rl.superseded(["lost"], [{"lost": lost}], {"other": merged})
            self.assertEqual((sup, real), ([], ["lost"]), lost)

    def test_data_windows_are_merge_guarded_with_normalized_extents(self):
        top = {"windows": [{"id": "code", "target": "node115", "start": 1, "end": 2}],
               "shards": ["shard.json"]}
        shard = {"windows": [],
                 "data_windows": [{"id": "shard-data", "target": "node115", "address": 48, "size": 16}]}
        companion = {"data_windows": [{"id": "data", "target": "node115", "address": 16, "size": 16}]}
        registries = {rl.REG: top, rl.DATA_REG: companion, "shard.json": shard}
        with mock.patch.object(rl, "load", side_effect=lambda rev, path: registries[path]):
            rows = rl.windows("HEAD")
        self.assertEqual(set(rows), {"code", "data", "shard-data"})
        self.assertEqual((rows["data"]["start"], rows["data"]["end"]), (16, 32))
        self.assertEqual((rows["shard-data"]["start"], rows["shard-data"]["end"]), (48, 64))

    def test_shard_alias_spellings_are_one_shard(self):
        shard = {"windows": [{"id": "shard-code", "target": "node115",
                              "start": 1, "end": 2}]}
        # The same shard listed by both indexes, under two
        # spellings, contributes its rows once.
        top = {"windows": [], "shards": ["shard.json"]}
        companion = {"data_windows": [], "shards": ["./shard.json"]}
        registries = {rl.REG: top, rl.DATA_REG: companion,
                      "shard.json": shard}
        with mock.patch.object(rl, "load",
                               side_effect=lambda rev, path: registries[path]):
            rows = rl.windows("HEAD")
        self.assertEqual(set(rows), {"shard-code"})
        # A respelled duplicate inside one index, and a respelled
        # index listed as its own shard, are refused.
        for shards in (["shard.json", "./shard.json"],
                       ["./" + rl.REG], ["research//byte-windows.json"]):
            bad_top = {"windows": [], "shards": shards}
            registries = {rl.REG: bad_top, rl.DATA_REG: None,
                          "shard.json": shard}
            with mock.patch.object(
                    rl, "load",
                    side_effect=lambda rev, path: registries.get(path)):
                with self.assertRaises(SystemExit):
                    rl.windows("HEAD")

    def test_file_loss(self):
        base = {"a.py": "1", "b.py": "1", "README.md": "1"}
        ours = {"a.py": "2", "b.py": "1", "new.json": "1", "README.md": "2"}
        theirs = {"a.py": "1", "b.py": "3", "README.md": "3"}
        clean = {"a.py": "2", "b.py": "3", "new.json": "1", "README.md": "4"}
        self.assertEqual(rl.file_loss(base, [ours, theirs], clean), [])
        self.assertEqual(rl.file_loss(base, [ours, theirs], dict(theirs)), ["a.py", "new.json"])
        gone = {"a.py": "2", "new.json": "1"}
        self.assertEqual(rl.file_loss(base, [gone, theirs], {"a.py": "2", "b.py": "3", "new.json": "1"}), [])
        self.assertEqual(rl.file_loss(base, [ours, theirs], {"a.py": "2", "b.py": "1", "new.json": "1"}), ["b.py"])

    def test_file_loss_registry_skip_is_not_a_bare_prefix(self):
        base = {"research/byte-windows.json": "1",
                "research/byte-windows/fp-x.json": "1",
                "research/byte-windows-notes.md": "1",
                "research/byte-windows2/x.json": "1"}
        ours = {path: "2" for path in base}
        self.assertEqual(rl.file_loss(base, [ours], dict(base)),
                         ["research/byte-windows-notes.md",
                          "research/byte-windows2/x.json"])


if __name__ == "__main__":
    unittest.main()
