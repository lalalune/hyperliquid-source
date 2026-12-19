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
        self.assertEqual(len(rows), 105)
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

    def test_controls_detected(self):
        controls = [line.split("\t") for line in self.texts["controls.tsv"].splitlines()[1:]]
        self.assertEqual(len(controls), 8)
        for row in controls:
            self.assertGreater(int(row[5]), 0, row[0])


if __name__ == "__main__":
    unittest.main()
