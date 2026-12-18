"""Replay the specialized client element with corruption controls."""
from pathlib import Path
import subprocess
import sys
import unittest


class ClientSpecializationTests(unittest.TestCase):
    def test_client(self):
        root = Path(__file__).resolve().parents[1]
        packet = root/'research/work-items/RE-005-node115-serialization-client-specialization'
        run = subprocess.run([sys.executable, '-B', packet/'rebuild.py', '--controls'],
                             cwd=root, text=True, capture_output=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, (packet/'offline.log').read_text())
        self.assertIn('0x27073e0 638 raw 577 non-reloc 574 candidates 1', run.stdout)
        self.assertIn('two builds identical, 638 corruptions rejected', run.stdout)
