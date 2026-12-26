"""Recorded comparison for the node 115 profiled read closure that clones the pointer behind its lock."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-arc-state-read-2a59e90"


class ArcStateReadTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 functions 1528 bytes", run.stdout)
        self.assertIn("controls rejected: 8 not applicable: 1", run.stdout)

    def test_registered_window(self):
        start, end = 0x2A59E90, 0x2A5A488
        rows = [r for r in load_registry(ROOT)["windows"]
                if r.get("target") == "node115" and r["start"] < end and r["end"] > start]
        self.assertEqual([(r["start"], r["end"], r["component"], unfilled(r)["evidence"]) for r in rows],
                         [(start, end, "info-api", str((PACKET / "records.json").relative_to(ROOT)))])


if __name__ == "__main__":
    unittest.main()
