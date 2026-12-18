"""Compare the heartbeat decoder and cleanup paths to node #115."""
from pathlib import Path
import subprocess
import sys
import unittest


class HeartbeatSnapshotTests(unittest.TestCase):
    def test_snapshot_and_prefix_difference(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-005-node115-serialization-heartbeat-snapshot"
        run = subprocess.run([sys.executable, "-B", packet / "rebuild.py", "--controls"],
                             cwd=root, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertEqual(run.stdout, (packet / "offline.log").read_text())
        self.assertIn("0x2702800 856 raw 817 non-reloc 812 candidates 1", run.stdout)
        self.assertIn("0x2cf04a0 741 raw 695 non-reloc 693 candidates 1", run.stdout)
        self.assertIn("same-crate prefix 661", run.stdout)
        self.assertIn("two builds identical, 53 corruptions rejected", run.stdout)
