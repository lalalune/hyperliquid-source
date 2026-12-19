"""RE-001 foundation: SmallMap JSON windows carry their compiled role in the label."""
import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-small-map-role-labels"


class SmallMapRoleLabelTests(unittest.TestCase):
    def test_replay_matches_committed_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(PACKET / "verify.py"), "--out", tmp], check=True, cwd=ROOT,
                           capture_output=True)
            for name in ("review.tsv", "summary.json"):
                self.assertEqual((Path(tmp) / name).read_text(), (PACKET / name).read_text(), name)

    def test_registry_labels_name_the_role(self):
        review = {r["window_id"]: r for r in csv.DictReader((PACKET / "review.tsv").open(), delimiter="\t")}
        self.assertEqual(len(review), 423)
        shard = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text())
        seen = 0
        for w in shard["windows"]:
            r = review.get(w["id"])
            if r:
                seen += 1
                self.assertEqual(w["label"], r["label"], w["id"])
                self.assertIn("(%s, " % r["role"], w["label"])
                self.assertEqual(w["component"], "foundation")
        self.assertEqual(seen, 423)


if __name__ == "__main__":
    unittest.main()
