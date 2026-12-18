"""Check the cost wrapper, encoder, dispatch table and I/O release in one build."""
from pathlib import Path
import subprocess
import sys
import unittest


class BatchCleanupTests(unittest.TestCase):
    def test_batch_cleanup(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-005-node115-serialization-batch-cleanup"
        run = subprocess.run([sys.executable, "-B", packet / "rebuild.py", "--controls"],
                             cwd=root, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertEqual(run.stdout, (packet / "offline.log").read_text())
        self.assertIn("0x5861e30 149 raw 135 non-reloc 133 candidates 1", run.stdout)
        self.assertIn("0x5b569b0 266 raw 248 non-reloc 246 candidates 1", run.stdout)
        self.assertIn("0x57e1970 206 raw 191 non-reloc 186 candidates 77", run.stdout)
        self.assertIn("32 table corruptions rejected", run.stdout)
        self.assertIn("two builds identical, 621 corruptions rejected", run.stdout)
