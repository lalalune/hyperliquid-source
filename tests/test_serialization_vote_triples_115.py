"""Check signature suffixes, row callback, and the uncredited alternate."""
from pathlib import Path
import subprocess
import sys
import unittest


class VoteTripleTests(unittest.TestCase):
    def test_triples(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-vote-triples/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0x542efe0 raw 476 of 482 candidates ['0x2e3c0f0', '0x542efe0']", result.stdout)
        self.assertIn("0x542c290 raw 608 of 617 candidates ['0x542c290']", result.stdout)
        self.assertIn("0x542bfd0 raw 693 of 702 candidates ['0x542bfd0']", result.stdout)
        self.assertIn("six boundary flips and eight nonzero operands checked", result.stdout)
