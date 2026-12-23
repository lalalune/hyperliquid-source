"""RE-008 issue 3928: the staking data referent census recomputes to the committed tables."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3928-staking-data-referents-115"
sys.path[:0] = [str(PACKET)]
import census  # noqa: E402


class StakingDataReferents115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recompute(self):
        rows = census.build()
        summary = census.summarize(rows)
        self.assertEqual(summary, json.loads((PACKET / "summary.json").read_text()))
        self.assertEqual(summary["total"]["staking_only_covered_by_other"], 0)
        head = (PACKET / "referents.tsv").read_text().splitlines()
        self.assertEqual(len(head) - 1, len(rows))


if __name__ == "__main__":
    unittest.main()
