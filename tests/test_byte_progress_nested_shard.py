"""Controls for nested shard lists in the byte-window registry reader.

Only the registry index lists shards. A shard carrying its own "shards"
list had it silently ignored by load_registry, so the windows in the
named shards never entered the registry or its denominator.
"""
import json
import os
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

    def test_shard_alias_listed_twice_is_refused(self):
        # The duplicate check compared spellings: "./shard.json"
        # beside "shard.json" read one file twice and counted
        # its windows twice in the registry and its denominator.
        with tempfile.TemporaryDirectory() as tmp:
            self.stage(tmp, {'schema_version': 1,
                             'windows': [{'id': 'shard-win'}]})
            Path(tmp, 'reg.json').write_text(json.dumps(
                {'schema_version': 1, 'windows': [],
                 'shards': ['shard.json', './shard.json']}))
            with self.assertRaisesRegex(ValueError, 'Duplicate shard'):
                byte_progress.load_registry(tmp, 'reg.json')

    def test_hardlinked_shard_alias_is_refused(self):
        # A hardlink alias has a different resolved path but is
        # the same file: listing both names double-counted it.
        with tempfile.TemporaryDirectory() as tmp:
            self.stage(tmp, {'schema_version': 1,
                             'windows': [{'id': 'shard-win'}]})
            os.link(Path(tmp, 'shard.json'), Path(tmp, 'alias.json'))
            Path(tmp, 'reg.json').write_text(json.dumps(
                {'schema_version': 1, 'windows': [],
                 'shards': ['shard.json', 'alias.json']}))
            with self.assertRaisesRegex(ValueError, 'Duplicate shard'):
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
