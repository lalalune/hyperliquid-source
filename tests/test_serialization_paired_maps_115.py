"""Offline build and comparison of the two-map branch of the greeting decoder."""
from pathlib import Path
import subprocess
import sys
import unittest


class PairedMapsTests(unittest.TestCase):
    def test_pair_and_both_constructors(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-paired-maps/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for line in ('0x5ad0aa0 740 raw 704 non-reloc 700 candidates 1',
                     '0x4dc0330 297 raw 273 non-reloc 269 candidates 2',
                     '0x4de6040 453 raw 424 non-reloc 417 candidates 3',
                     '0x5b29190 171 raw 164 non-reloc 163',
                     'single iterator consumer 631',
                     'unwind corruptions rejected 6',
                     'two builds identical, 36 corruptions rejected'):
            self.assertIn(line, result.stdout)
