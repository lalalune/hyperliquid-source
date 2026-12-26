"""RE-008 issue 3928: the staking data referent census recomputes to the committed referent table."""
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
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'census.py', 'offline.log', 'referents.tsv', 'staking-windows.tsv', 'summary.json'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recompute(self):
        """Coverage follows the live registry; the referent set and use counts come from #115 and the recorded inventory."""
        snapshot = json.loads((PACKET / "summary.json").read_text())
        starts = {int(va, 16) for va in snapshot["inventory_starts"]}
        self.assertGreater(len(starts), 0)
        rows = census.build(starts_set=starts)
        keys = ("va", "section", "kinds", "staking_users", "other_users", "staking_only")
        lines = (PACKET / "referents.tsv").read_text().splitlines()
        head = lines[0].split("\t")
        committed = [dict(zip(head, line.split("\t"))) for line in lines[1:]]
        self.assertEqual([tuple(str(r[k]) for k in keys) for r in rows],
                         [tuple(r[k] for k in keys) for r in committed])
        summary = census.summarize(rows)
        for part in ("referents", "staking_only"):
            self.assertEqual(summary["total"][part], snapshot["total"][part])


if __name__ == "__main__":
    unittest.main()
