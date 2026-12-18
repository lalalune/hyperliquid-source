"""Static #115 GreetingHash code, constants and cleanup replay."""
from pathlib import Path
import subprocess
import sys
import unittest


class GreetingHashTests(unittest.TestCase):
    def test_greeting_hash(self):
        root = Path(__file__).resolve().parents[1]
        packet = root/'research/work-items/RE-005-node115-serialization-greeting-hash'
        result = subprocess.run([sys.executable, '-B', packet/'rebuild.py', '--controls'],
                                cwd=root, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout.splitlines()[1:], (packet/'offline.log').read_text().splitlines()[1:])
        self.assertIn('identical text with wrong maximum rejected', result.stdout)
        self.assertIn('0x582b520 raw 1938 of 1992', result.stdout)
        self.assertIn('0x2ce1dc0 raw 3089 of 3186', result.stdout)
        self.assertIn("'lsda_exact': 2", result.stdout)
