"""Recorded comparison for the node 115 perpDexLimits result destructor (0x29e4f80)."""
from pathlib import Path
import subprocess
import sys
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

PACKET = ROOT / "research/work-items/RE-012-i3921-perp-dex-limits-result-drop"


class InfoApiPerpDexLimitsResultDropTest(unittest.TestCase):
    def test_recorded_body_and_negative_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("8 negative controls rejected", run.stdout)
        self.assertIn("PASS: 1 FDEs, 532 B compared, 506 raw-equal, 28 relocation bytes", run.stdout)

    def test_peers(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "peers.py")],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout.count("equal to 0x29e4f80 after resolving targets: True"), 3)

    def test_registered_window(self):
        rows = [r for r in load_registry(ROOT)["windows"] if r.get("target") == "node115"
                and r["start"] == 0x29E4F80]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["end"], row["component"]), (0x29E5194, "info-api"))
        own, = packet_rows(ROOT, rows, PACKET.name)
        self.assertEqual(own["evidence"], str((PACKET / "records.json").relative_to(ROOT)))


if __name__ == "__main__":
    unittest.main()
