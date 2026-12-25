"""Recorded comparison for the node 115 annotation brief view 0x2f05140."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-annotation-brief-2f05140"


class AnnotationBriefTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 339 B compared, 299 raw-equal, 40 relocation bytes, 0 other differences", run.stdout)
        self.assertIn("symbol 0x2eea710 ", run.stdout)
        self.assertIn("symbol 0x64df480 _rjem_malloc", run.stdout)

    def test_registered_window(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x2F05293 and r["end"] > 0x2F05140]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x2F05140, 0x2F05293, "assets"))
        exp_ev = str((PACKET / "records.json").relative_to(ROOT))
        cur = rows[0]
        while cur.get("evidence") != exp_ev and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        self.assertEqual(cur["evidence"], exp_ev)


if __name__ == "__main__":
    unittest.main()
