import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-reviewed-type-owners"


def registry():
    reg = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = {}
    for p in ["research/byte-windows.json"] + reg.get("shards", []):
        for w in json.loads((ROOT / p).read_text()).get("windows", []):
            if w.get("target") == "node115":
                out[w["id"]] = w
    return out


class ReviewedTypeOwnersTests(unittest.TestCase):
    def test_replay_matches_committed_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(PACKET / "verify.py"), "--out", tmp], check=True, cwd=ROOT,
                           capture_output=True)
            for name in ("review.tsv", "summary.json"):
                self.assertEqual((Path(tmp) / name).read_text(), (PACKET / name).read_text(), name)

    def test_moved_windows_sit_with_transport(self):
        reg = registry()
        moved = list(csv.DictReader((PACKET / "moved.tsv").open(), delimiter="\t"))
        self.assertEqual(len(moved), 3)
        for r in moved:
            w = reg[r["window_id"]]
            self.assertEqual(w["component"], "transport")
            self.assertFalse(w.get("dependency"))
            self.assertIn("GossipPriorityGasAuctionChange", w["label"])

    def test_unsettled_owners_stay(self):
        reg = registry()
        rows = list(csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t"))
        kept = [r for r in rows if r["verdict"].startswith("kept")]
        self.assertEqual(len(kept), 64)
        for r in kept:
            self.assertEqual(reg[r["window_id"]]["component"], "foundation", r["window_id"])


if __name__ == "__main__":
    unittest.main()
