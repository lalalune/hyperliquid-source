"""RE-008-node115-consensus-multistep-trace: re-derive the #115 multi-step consensus traces."""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-multistep-trace"


def load():
    spec = importlib.util.spec_from_file_location("re008_multistep_trace", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
    return module


class MultistepTrace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = load()
        cls.texts = cls.trace.derive(cls.trace.x.load_image())

    def test_retained_tables_reproduce(self):
        for name, text in self.texts.items():
            self.assertEqual((PACKET / name).read_text(encoding="utf-8"), text, name)

    def test_trace_properties(self):
        rows = {r[0]: r for r in (line.split("\t") for line in self.texts["trace.tsv"].splitlines()[1:])}
        self.assertEqual(len(rows), 189)
        # Equivocating certificates are reported against the first hash and never stored.
        self.assertTrue(rows["A04"][17].startswith("conflict:2:b2x:b2"))
        self.assertIn("2=b2", rows["A04"][9])
        # A repeated local timeout queues again; the last TC follows a TC advance.
        self.assertEqual((rows["A06"][16], rows["A07"][16], rows["A10"][16]), ("2", "2,2", "2,2,2,3"))
        # A QC advance after a TC stores None.
        self.assertEqual((rows["A09"][12], rows["A11"][12]), ("round=3", "none"))
        # Eviction forgets a round; a restart forgets every round.
        self.assertNotIn("conflict", rows["B06"][17])
        self.assertNotIn("conflict", rows["A19"][17])
        self.assertTrue(rows["B07"][17].startswith("conflict:4:b4x:b4"))
        # The 65th round moves the map to the tree form, which still detects conflicts.
        self.assertTrue(rows["C64"][9].startswith("ring:") and rows["C65"][9].startswith("tree1:"))
        self.assertTrue(rows["C68"][17].startswith("conflict:10:c10x:c10"))
        # Votes: one per round, queued behind the timeouts; a conflicting proposal in the voted
        # round is refused; the QC for the voted round leaves the earliest vote time, so the
        # next round votes at once; a timeout stops the vote; the lower-key candidate decides.
        self.assertEqual([rows[i][3] for i in ("D04", "D05", "D07", "D09", "D12", "D20", "D22")],
                         ["vote", "pacing", "voted", "voted", "vote", "timed_out", "no_block"])
        self.assertEqual(rows["D26"][16], "1,1,2,2,1")
        self.assertEqual((rows["D30"][3], rows["D32"][3], rows["D36"][3], rows["D38"][3]),
                         ("time_order", "vote", "parent_missing", "parent_missing"))
        self.assertEqual((rows["D10"][14], rows["D39"][14]), ("0xfd55ea:100:50000000", "0xfd55ea:100:400000000"))
        self.assertEqual((rows["D42"][3], rows["D46"][3], rows["D50"][3]), ("drift", "vote", "drift"))
        # Registration 0x2e1da10: the first insertion turns the ring into a tree; a duplicate is
        # refused; a second block for a round is refused until its hash is certified, then
        # displaces the pending one (whose child stays and loses its parent); a missing ancestor
        # does not stop the registration; the committed round bounds staleness.
        self.assertEqual((rows["E02"][3], rows["E02"][18], rows["E03"][3]), ("ok:0", "tree0:b1/1", "not_new"))
        self.assertEqual([rows[i][3] for i in ("E10", "E12", "E13", "E14", "E16", "E18")],
                         ["conflict", "ok:1", "conflict", "conflict", "parent_missing", "ok:1"])
        self.assertIn("liner:evicting_displaced_block", rows["E12"][17])
        self.assertEqual(rows["E12"][18], "tree0:b1/1,b3c/3,b2y/2")
        self.assertTrue(rows["E22"][17].startswith("lazy_once;") and rows["E22"][3] == "ok:0")
        self.assertEqual((rows["E25"][3], rows["E26"][3], rows["E32"][3]), ("stale:1:2", "conflict", "conflict"))

    def test_controls_detected(self):
        controls = [line.split("\t") for line in self.texts["controls.tsv"].splitlines()[1:]]
        self.assertEqual(len(controls), 22)
        for row in controls:
            self.assertGreater(int(row[5]), 0, row[0])


if __name__ == "__main__":
    unittest.main()
