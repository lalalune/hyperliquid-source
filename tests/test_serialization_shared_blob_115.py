"""Rebuild the node #115 shared payload callback and both byte readers."""
from pathlib import Path
import subprocess
import sys
import unittest


class SharedBlobTests(unittest.TestCase):
    def test_shared_payload(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-005-node115-serialization-shared-blob"
        run = subprocess.run([sys.executable, "-B", packet / "rebuild.py", "--controls"],
                             cwd=root, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertEqual(run.stdout, (packet / "offline.log").read_text())
        self.assertIn("0x4e05f10 199 raw 177 non-reloc 175 candidates 1", run.stdout)
        self.assertIn("local u64 191 target 229", run.stdout)
        self.assertIn("two builds identical, 16 corruptions rejected", run.stdout)
