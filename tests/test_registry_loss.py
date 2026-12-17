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


if __name__ == "__main__":
    unittest.main()
