"""Replay the greeting callback and the four uncredited callees."""
from pathlib import Path
import subprocess
import sys
import unittest


class GreetingSignatureTests(unittest.TestCase):
    def test_callback_and_callees(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / 'research/work-items/RE-005-node115-serialization-greeting-signature'
        run = subprocess.run([sys.executable, '-B', packet/'rebuild.py', '--controls'],
                             cwd=root, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout.splitlines()[1:], (packet/'offline.log').read_text().splitlines()[1:])
        self.assertEqual(run.stdout.count('register True'), 1)
        self.assertIn('0x2e3c0f0 raw 474 of 482 non-reloc 474 register True', run.stdout)
        self.assertIn('0x2cd7d90 raw 508 of 540 non-reloc 508 register False', run.stdout)
        self.assertIn('identical builds and rejected mutations 27', run.stdout)
