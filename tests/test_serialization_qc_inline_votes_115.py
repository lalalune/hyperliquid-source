"""Offline object and exception table comparison for the QC decoder."""
from pathlib import Path
import subprocess
import sys
import unittest


class InlineVotesTests(unittest.TestCase):
    def test_qc_and_dedup_rebuild(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-qc-inline-votes/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('0x2e3c2e0 985 raw 925 non-reloc 925', result.stdout)
        self.assertIn("0x2318520 raw 499 matches ['0x2318520', '0x5b2d7c0']", result.stdout)
        self.assertIn('two builds identical, 17 corruptions rejected', result.stdout)
