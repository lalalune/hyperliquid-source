"""Cargo feature witnesses for clap, rocksdb, tokio, blake3, const-hex, hyper and axum in node #115 (Refs #11389)."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11389-feature-witnesses-ext'


class FeatureWitnessesExt115Test(unittest.TestCase):
    def test_features_reproduce_and_controls_reject(self):
        done = subprocess.run(
            [sys.executable, '-B', str(PACKET / 'probe.py'), '--check', '--controls'],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        self.assertEqual(done.returncode, 0, done.stderr + done.stdout)
        self.assertIn('OK: 23 feature witnesses reproduced', done.stdout)
        self.assertEqual(done.stdout.count('control rejected:'), 4)

        rows = {}
        for line in (PACKET / 'features.tsv').read_text(encoding='utf-8').splitlines()[1:]:
            crate, feature, state = line.split('\t')[:3]
            rows[(crate, feature)] = state

        self.assertEqual(len(rows), 23)
        self.assertEqual(rows[('clap 2.34.0', 'vec_map')], 'on')
        self.assertEqual(rows[('clap 2.34.0', 'wrap_help')], 'off')
        self.assertEqual(rows[('clap 2.34.0', 'yaml')], 'off (inference)')
        for codec in ('snappy', 'zlib', 'bzip2', 'lz4', 'zstd'):
            self.assertEqual(rows[('rocksdb 0.21.0', codec)], 'on')
        for feat in ('rt', 'rt-multi-thread', 'net', 'time', 'process', 'signal', 'io-util', 'sync'):
            self.assertEqual(rows[('tokio 1.53.1', feat)], 'on')
        self.assertEqual(rows[('blake3 1.7.0', 'pure')], 'off')
        self.assertEqual(rows[('const-hex 1.14.0/1.14.1', 'force-generic')], 'off')
        for feat in ('http1', 'http2', 'server'):
            self.assertEqual(rows[('hyper 0.14.x', feat)], 'on')
        for feat in ('json', 'tokio'):
            self.assertEqual(rows[('axum 0.6.20', feat)], 'on')


if __name__ == '__main__':
    unittest.main()
