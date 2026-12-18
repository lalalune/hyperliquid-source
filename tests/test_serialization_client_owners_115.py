"""Rebuild both client boundaries and check every code byte and the LSDA."""
from pathlib import Path
import subprocess
import sys
import unittest


class ClientOwnersTests(unittest.TestCase):
    def test_client_owners(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-005-node115-serialization-client-owners"
        run = subprocess.run([sys.executable, "-B", packet / "rebuild.py", "--controls"],
                             cwd=root, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertEqual(run.stdout, (packet / "offline.log").read_text())
        self.assertIn("0x4fbad90 632 raw 568 non-reloc 564 candidates 1", run.stdout)
        self.assertIn("0x5ab7f10 74 raw 70 non-reloc 70 candidates 1", run.stdout)
        self.assertIn("including exception specification 0x386924 61", run.stdout)
        self.assertIn("two builds identical, 706 corruptions rejected", run.stdout)
