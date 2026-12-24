"""Recorded comparison for the node 115 reply destructor 0x29f09e0 (relocation-qualified match)."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-user-reply-drop-29f09e0"


class UserReplyDropTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 353 B compared, 303 raw-equal, 52 relocation bytes, 0 other differences", run.stdout)
        for callee in ("0x22fe8a0", "0x2329980", "0x230ebb0", "0x29f36d0"):
            self.assertIn("symbol %s " % callee, run.stdout)

    def test_registered_window(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] < 0x29F0B41 and r["end"] > 0x29F09E0]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x29F09E0, 0x29F0B41, "info-api"))
        self.assertEqual(rows[0]["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
