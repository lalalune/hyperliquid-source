"""Rebuild the #115 QC map with its caller and check the masked twins."""
from pathlib import Path
import subprocess
import sys
import unittest


class OutlinedVotesTests(unittest.TestCase):
    def test_qc_map(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-qc-outlined-votes/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('0x4de6470 453 raw 423 non-reloc 417', result.stdout)
        self.assertIn('private caller only 450 bytes', result.stdout)
        self.assertIn('two builds identical, 11 corruptions rejected', result.stdout)
