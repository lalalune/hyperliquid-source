"""Static replay of the lower block and proof readers on node #115."""
from pathlib import Path
import subprocess
import sys
import unittest


class ProofBlockTests(unittest.TestCase):
    def test_lower_readers(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / 'research/work-items/RE-005-node115-serialization-proof-block'
        result = subprocess.run([sys.executable, '-B', packet/'rebuild.py', '--controls'],
                                cwd=root, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0x2831880 raw 708 of 744 unique ['0x2831880'] non-reloc 704", result.stdout)
        self.assertIn("0x282daa0 raw 948 of 1000 unique ['0x282daa0'] non-reloc 944", result.stdout)
        self.assertIn('callee 0x2cd7830 source 291 target 291 raw 287 outside 283', result.stdout)
        self.assertIn('1744 bit flips, two truncations, eight unwind mutations rejected', result.stdout)
