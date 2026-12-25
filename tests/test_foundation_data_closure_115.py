"""RE-001 foundation data closure: rip-relative targets of first-party foundation code and their coverage.

The registry grows all the time, so the replay is compared on ELF facts only: every committed target that the replay
still reaches keeps its section, and every target that is open in both keeps its kind."""
import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-data-closure"


def rows(path):
    return {r["target"]: r for r in csv.DictReader(path.open(), delimiter="\t")}


class FoundationDataClosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        subprocess.run([sys.executable, str(PACKET / "verify.py"), "--out", cls.tmp.name], check=True, cwd=ROOT,
                       capture_output=True)
        cls.now = rows(Path(cls.tmp.name) / "refs.tsv")
        cls.committed = rows(PACKET / "refs.tsv")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_committed_summary_counts_committed_rows(self):
        s = json.loads((PACKET / "summary.json").read_text())
        self.assertEqual(s["distinct_rip_relative_targets"], len(self.committed))
        self.assertEqual(sum(s["by_section_and_status"].values()), len(self.committed))
        opened = [r for r in self.committed.values() if r["status"] == "open"]
        self.assertEqual(sum(s["open_by_kind"].values()), len(opened))

    def test_sections_and_kinds_reproduce(self):
        shared = set(self.now) & set(self.committed)
        self.assertGreater(len(shared), 2500)
        for t in shared:
            a, b = self.now[t], self.committed[t]
            self.assertEqual(a["section"], b["section"], t)
            if a["status"] == b["status"] == "open":
                self.assertEqual(a["kind"], b["kind"], t)

    def test_known_rows(self):
        self.assertTrue(self.committed["0x63f8d58"]["covered_by"].startswith("node115-foundation-deplocation-63f8d58|"))
        self.assertEqual(self.committed["0x64df4a0"]["section"], ".got")


if __name__ == "__main__":
    unittest.main()
