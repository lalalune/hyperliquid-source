import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-owner-evidence"
spec = importlib.util.spec_from_file_location("abci_owner_evidence", PACKET / "evidence.py")
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


class OwnerEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = evidence.read(PACKET / "evidence.tsv")
        cls.live = evidence.build({int(r[0], 16): r[3] for r in cls.rows}, 4)

    def test_table_reproduces(self):
        self.assertEqual([list(map(str, r)) for r in self.live], self.rows)

    def test_totals(self):
        totals = evidence.summary(self.rows)
        self.assertEqual(totals["one-component abci"], (8, 16438))
        other = [v for k, v in totals.items() if k.startswith("one-component") and k != "one-component abci"]
        self.assertEqual((sum(n for n, _ in other), sum(b for _, b in other)), (34, 73220))
        self.assertEqual((len(self.rows), sum(int(r[2]) for r in self.rows)), (972, 852255))

    def test_no_owner_without_private_location(self):
        for row in self.rows:
            if not row[6]:
                self.assertEqual(row[5], "open")

    def test_changed_owner_is_detected(self):
        row = next(i for i, r in enumerate(self.rows) if r[5] == "abci")
        wrong = [list(r) for r in self.rows]
        wrong[row][5] = "exchange"
        self.assertNotEqual([list(map(str, r)) for r in self.live], wrong)


if __name__ == "__main__":
    unittest.main()
