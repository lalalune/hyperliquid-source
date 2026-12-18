import json
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3929-rust-core-p06-userstates-drop'
SHARD = ROOT / 'research/byte-windows/dep-rust-core-p06-userstates-drop.json'


class UserStatesDropTest(unittest.TestCase):
    def test_bodies_against_target_and_corrupted_bodies(self):
        census = runpy.run_path(str(PACKET / 'census.py'))
        doc, blob = census['load']()
        self.assertEqual(census['verify'](doc, blob), {'windows': 5, 'bytes': 5025, 'raw_equal': 4456})
        self.assertEqual(census['self_test'](doc, blob), 5)

    def test_shard_follows_the_census(self):
        doc = json.loads((PACKET / 'census.json').read_text())
        windows = json.loads(SHARD.read_text())['windows']
        self.assertEqual([(w['start'], w['end'], w['id']) for w in windows], [(r['start'], r['end'], r['id']) for r in doc['records']])
        registry = json.loads((ROOT / 'research/byte-windows.json').read_text())
        self.assertIn(SHARD.relative_to(ROOT).as_posix(), registry['shards'])


if __name__ == '__main__':
    unittest.main()
