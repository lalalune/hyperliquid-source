"""Controls for nested shard lists in the byte-window registry reader.

Only the registry index lists shards. A shard carrying its own "shards"
list had it silently ignored by load_registry, so the windows in the
named shards never entered the registry or its denominator.
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import byte_progress


class NestedShardTests(unittest.TestCase):
    def stage(self, root, shard):
        Path(root, 'nested.json').write_text(json.dumps(
            {'schema_version': 1, 'windows': [{'id': 'nested-win'}]}))
        Path(root, 'shard.json').write_text(json.dumps(shard))
        Path(root, 'reg.json').write_text(json.dumps(
            {'schema_version': 1, 'windows': [], 'shards': ['shard.json']}))

    def test_nested_shard_list_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.stage(tmp, {'schema_version': 1,
                             'windows': [{'id': 'shard-win'}],
                             'shards': ['nested.json']})
            with self.assertRaisesRegex(ValueError, 'Nested shard list'):
                byte_progress.load_registry(tmp, 'reg.json')

    def test_plain_and_empty_shard_lists_still_load(self):
        for shard in ({'schema_version': 1,
                       'windows': [{'id': 'shard-win'}]},
                      {'schema_version': 1,
                       'windows': [{'id': 'shard-win'}], 'shards': []}):
            with tempfile.TemporaryDirectory() as tmp:
                self.stage(tmp, shard)
                registry = byte_progress.load_registry(tmp, 'reg.json')
                self.assertEqual([w['id'] for w in registry['windows']],
                                 ['shard-win'])


if __name__ == '__main__':
    unittest.main()
