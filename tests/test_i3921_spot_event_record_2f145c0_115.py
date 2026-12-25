"""Recorded comparison for the node 115 spot event record constructor 0x2f145c0 (component assets)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-spot-event-record-2f145c0"


class SpotEventRecordTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("9 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 662 B compared, 618 raw-equal, 44 relocation bytes, 0 other differences", run.stdout)
        self.assertIn("symbol 0x64e8bd0 kind_name", run.stdout)
        self.assertIn("constants compared: 5", run.stdout)

    def test_registered_window(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x2F14856 and r["end"] > 0x2F145C0]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x2F145C0, 0x2F14856, "assets"))
        exp_ev = str((PACKET / "records.json").relative_to(ROOT))
        cur = rows[0]
        while cur.get("evidence") != exp_ev and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        self.assertEqual(cur["evidence"], exp_ev)


if __name__ == "__main__":
    unittest.main()
