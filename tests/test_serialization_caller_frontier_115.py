"""Caller frontier of the 65 serialization windows in node #115. Nothing captured executes."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-caller-frontier"


class CallerFrontier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "frontier.py"))
        cls.doc = cls.v["census"]()

    def test_committed_census(self):
        binary_only = self.v["binary_only"]
        self.assertEqual(binary_only(json.loads((PACKET / "census.json").read_text())), binary_only(self.doc))

    def test_counts(self):
        callers = self.doc["callers"]
        outside = [c for c in callers if not c["inside_window_set"]]
        self.assertEqual((65, 209, 191), (self.doc["windows"], len(callers), len(outside)))
        self.assertEqual(608, sum(len(c["edges"]) for c in callers))

    def test_known_edges(self):
        by = {c["start"]: c["edges"] for c in self.doc["callers"]}
        self.assertEqual([["0x2cd7843", "call", "0x2cd7d90"], ["0x2cd7876", "call", "0x2cd7d90"]], by["0x2cd7830"])
        self.assertEqual("0x5822490", self.doc["got_slots"]["0x64e7f70"])
        self.assertEqual("0x5822700", self.doc["got_slots"]["0x64e7f78"])


if __name__ == "__main__":
    unittest.main()
