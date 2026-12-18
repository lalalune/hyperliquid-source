"""Verify both xrefs, full FDE, reader guards, bytes and unwind."""
from pathlib import Path
import subprocess
import sys
import unittest


class AddressReaderTests(unittest.TestCase):
    def test_address_reader(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-address20-reader/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0x581fec0 raw 141 of 141 unique ['0x581fec0']", result.stdout)
        self.assertIn("0x5820c70 raw 465 of 469 unique ['0x5820c70'] non-reloc 465", result.stdout)
        self.assertIn("0x5820e50 raw 459 of 463 unique ['0x5820e50'] non-reloc 459", result.stdout)
        self.assertIn('141 single-bit mutations detected', result.stdout)
