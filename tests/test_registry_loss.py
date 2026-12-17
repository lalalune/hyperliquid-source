import importlib.util, unittest
from pathlib import Path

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

    def test_duplicate_window_id_is_refused_not_overwritten(self):
        data = {
            rl.REG: {"windows": [w("a", 1)], "shards": ["s1.json"]},
            "s1.json": {"windows": [w("a", 2), w("b")]},
        }
        orig = rl.load
        rl.load = lambda rev, path: data[path]
        try:
            with self.assertRaises(SystemExit):
                rl.windows("HEAD")
            data[rl.REG] = {"windows": [], "shards": ["s1.json", "s1.json"]}
            data["s1.json"] = {"windows": [w("a")]}
            with self.assertRaises(SystemExit):
                rl.windows("HEAD")
            data[rl.REG] = {"windows": [w("a")], "shards": ["s1.json"]}
            data["s1.json"] = {"windows": [w("b")]}
            self.assertEqual(sorted(rl.windows("HEAD")), ["a", "b"])
        finally:
            rl.load = orig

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


if __name__ == "__main__":
    unittest.main()
