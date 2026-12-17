"""Compile node #115 greeting and address-map decoders against the captured ELF."""
from pathlib import Path
import subprocess
import sys
import unittest


class GreetingMapsTests(unittest.TestCase):
    def test_parents_maps_and_cleanup(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-greeting-maps/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for line in ('0x27392f0 634 raw 598 non-reloc 594 candidates 1',
                     '0x2dafd30 297 raw 269 non-reloc 269 candidates 2',
                     '0x2dd25f0 453 raw 417 non-reloc 417 candidates 3',
                     '0x2707930 353 raw 327 non-reloc 325 candidates 1',
                     '0x2dd27c0 445 raw 409 non-reloc 409 candidates 1',
                     '0x2784410 43 raw 35 non-reloc 35 candidates 20',
                     '0x2777090 39 raw 31 non-reloc 31 candidates 68',
                     'default import limit (631, 351)',
                     'unwind corruptions rejected 6',
                     'two builds identical, 60 corruptions rejected'):
            self.assertIn(line, result.stdout)
