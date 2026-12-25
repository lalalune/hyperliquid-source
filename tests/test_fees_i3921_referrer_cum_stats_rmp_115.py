"""Recorded comparison for the node 115 msgpack encoders of the referral cumulative stats."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-006-i3921-referrer-cum-stats-rmp"
WINDOWS = {0x273B550: 0x273B78B, 0x273B790: 0x273BB04}


class FeesReferrerCumStatsRmpTest(unittest.TestCase):
    def test_recorded_bodies_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("9 negative controls rejected", run.stdout)
        self.assertIn("PASS: 2 FDEs, 1455 B compared, 1292 raw-equal, 164 relocation bytes", run.stdout)

    def test_registered_windows(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] in WINDOWS]
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual((row["end"], row["component"]), (WINDOWS[row["start"]], "fees"))
            exp_ev = str((PACKET / "records.json").relative_to(ROOT))
            cur = row
            while cur.get("evidence") != exp_ev and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur["evidence"], exp_ev)


if __name__ == "__main__":
    unittest.main()
