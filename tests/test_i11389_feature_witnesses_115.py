"""Cargo feature witnesses for serde_json, clap and tokio in node 115 reproduce from the ELF (Refs 11389)."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11389-feature-witnesses'


class FeatureWitnesses115Test(unittest.TestCase):
    def test_features_reproduce(self):
        done = subprocess.run([sys.executable, '-B', str(PACKET / 'probe.py'), '--check'],
                              capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(done.returncode, 0, done.stderr + done.stdout)
        rows = {}
        for line in (PACKET / 'features.tsv').read_text().splitlines()[1:]:
            crate, feature, state = line.split(chr(9))[:3]
            rows[(crate, feature)] = state
        self.assertEqual(rows[('serde_json', 'preserve_order')], 'on')
        self.assertEqual(rows[('serde_json', 'unbounded_depth')], 'on')
        self.assertEqual(rows[('serde_json', 'raw_value')], 'on')
        self.assertEqual(rows[('clap 2.34.0', 'suggestions')], 'off')
        self.assertEqual(rows[('clap 2.34.0', 'color')], 'off')
        self.assertEqual(rows[('tokio 1.53.1', 'parking_lot')], 'on')


if __name__ == '__main__':
    unittest.main()
