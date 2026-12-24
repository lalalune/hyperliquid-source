"""Controls for hardlink aliases between byte-registry files.

Shard/index identity was compared by resolved path only, so a shard
hardlinked to the index (or to another shard) passed as a distinct
file: writing the shard payload and then the index payload rewrote
one inode twice and the shard's windows were lost. Identity is the
inode, as in evidence_exports.
"""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from byte_windows_io import replace_windows


class HardlinkAliasTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'research/byte-windows').mkdir(parents=True)
        self.index = self.root / 'research/byte-windows.json'
        self.shard = self.root / 'research/byte-windows/a.json'

    def write_index(self, shards):
        self.index.write_text(json.dumps(
            {'schema_version': 1, 'shards': shards, 'windows': [{'id': 'w0'}]}))

    def test_shard_hardlinked_to_index_is_refused(self):
        self.write_index(['research/byte-windows/a.json'])
        os.link(self.index, self.shard)
        with self.assertRaisesRegex(ValueError, 'another registry file'):
            replace_windows(self.root, {'w0': {'id': 'w0', 'v': 2}})

    def test_shards_hardlinked_to_each_other_are_refused(self):
        self.write_index(['research/byte-windows/a.json',
                          'research/byte-windows/b.json'])
        self.shard.write_text(json.dumps(
            {'schema_version': 1, 'windows': [{'id': 'w1'}]}))
        os.link(self.shard, self.root / 'research/byte-windows/b.json')
        with self.assertRaisesRegex(ValueError, 'another registry file'):
            replace_windows(self.root, {'w1': {'id': 'w1', 'v': 2}})
        rows = json.loads(self.shard.read_text())['windows']
        self.assertEqual(rows, [{'id': 'w1'}])

    def test_distinct_shard_still_replaces(self):
        self.write_index(['research/byte-windows/a.json'])
        self.shard.write_text(json.dumps(
            {'schema_version': 1, 'windows': [{'id': 'w1'}]}))
        replace_windows(self.root, {'w1': {'id': 'w1', 'v': 2}})
        rows = json.loads(self.shard.read_text())['windows']
        self.assertEqual(rows, [{'id': 'w1', 'v': 2}])


if __name__ == '__main__':
    unittest.main()
