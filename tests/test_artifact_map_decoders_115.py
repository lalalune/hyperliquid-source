"""Recheck the RE-008 node-runtime artifact object decoder windows against node 115."""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / 'research/work-items/RE-008-node115-artifact-map-decoders'
SHARD = ROOT / 'research/byte-windows/node-runtime-artifact-map-decoders.json'


def census():
    return json.loads((PACKET / 'census.json').read_text(encoding='utf-8'))


class ArtifactMapDecoders(unittest.TestCase):
    def test_saved_bodies_and_corruption_controls(self):
        doc = census()
        run = subprocess.run([sys.executable, str(PACKET / 'census.py'), '--verify'],
                             cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('verified %d windows %d bytes' % (doc['windows_total'], doc['bytes_total']), run.stdout)

    def test_shard_is_the_census(self):
        shard = json.loads(SHARD.read_text(encoding='utf-8'))
        self.assertEqual([(w['start'], w['end'], w['component']) for w in shard['windows']],
                         [(w['start'], w['end'], w['component']) for w in census()['windows']])

    def test_log_states_the_census(self):
        doc = census()
        log = (PACKET / 'offline.log').read_text(encoding='utf-8')
        self.assertIn('windows %d bytes %d raw-equal %d' % (doc['windows_total'], doc['bytes_total'], doc['raw_equal_bytes']), log)

    def test_no_registry_dependency(self):
        locks = list(sorted((PACKET / 'harness').glob('*/Cargo.lock')))
        self.assertTrue(locks)
        for lock in locks:
            self.assertIsNone(re.search(r'^source = .registry', lock.read_text(encoding='utf-8'), re.M), lock)


if __name__ == '__main__':
    unittest.main()
