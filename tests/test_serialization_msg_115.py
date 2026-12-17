"""Replay the #115 seven-tag Msg decoder and its corruption controls."""
from pathlib import Path
import subprocess
import sys
import unittest


class MsgTests(unittest.TestCase):
    def test_dispatch(self):
        root = Path(__file__).resolve().parents[1]
        packet = root/'research/work-items/RE-005-node115-serialization-msg'
        result = subprocess.run([sys.executable, '-B', packet/'rebuild.py', '--controls'],
                                cwd=root, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertEqual(result.stdout.splitlines()[1:], (packet/'offline.log').read_text().splitlines()[1:])
        self.assertIn('0x2b6aea0 raw 3074 of 3145', result.stdout)
        self.assertIn('non-reloc 3065', result.stdout)
        self.assertIn('seven table and three unwind mutations rejected', result.stdout)
