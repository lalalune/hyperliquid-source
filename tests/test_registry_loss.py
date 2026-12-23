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

    def test_file_loss_mode_only_change_set_back_by_merge(self):
        # A chmod +x changes no blob; blobs() must keep the mode or the
        # merge resetting it reports no loss.
        listing = b"100755 blob abc\tscripts/run.sh\x00100644 blob def\ta.py\x00"
        with mock.patch.object(rl.subprocess, "run",
                               return_value=mock.Mock(stdout=listing)):
            entries = rl.blobs("HEAD")
        self.assertEqual(entries, {"scripts/run.sh": ("100755", "abc"),
                                   "a.py": ("100644", "def")})
        base = {"scripts/run.sh": ("100644", "abc")}
        ours = {"scripts/run.sh": ("100755", "abc")}
        self.assertEqual(rl.file_loss(base, [ours], dict(base)), ["scripts/run.sh"])
        self.assertEqual(rl.file_loss(base, [ours], dict(ours)), [])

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
