"""Compare the two signed-row paths in the #115 decoder and new Rust objects."""
from pathlib import Path
import subprocess
import sys
import unittest


class SignedRowsTests(unittest.TestCase):
    def test_fields_and_error_edges(self):
        root = Path(__file__).resolve().parents[1]
        packet = root/'research/work-items/RE-005-node115-serialization-signed-rows'
        result = subprocess.run([sys.executable, '-B', packet/'rebuild.py', '--controls'],
                                cwd=root, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout.splitlines()[2:], (packet/'offline.log').read_text().splitlines()[2:])
        self.assertIn('rejected payload-first pair with identical five callees', result.stdout)
        self.assertIn("'cfa_exact': 9", result.stdout)
