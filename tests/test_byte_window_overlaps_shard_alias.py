"""A shard spelling Windows cannot hold as a file is not a shard."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_window_overlaps import collect  # noqa: E402

REG = 'research/byte-windows.json'


def read_from(files):
    return lambda path: files.get(path)


class ShardAliasTests(unittest.TestCase):
    def refused(self, shard):
        files = {REG: json.dumps(
            {'schema_version': 1, 'windows': [], 'shards': [shard]})}
        with self.assertRaises(SystemExit) as caught:
            collect(read_from(files))
        self.assertEqual(caught.exception.code, 2)

    def test_windows_alias_spellings_are_refused(self):
        # 's.json:stream' is an NTFS alternate data stream of s.json,
        # 'con.json' a reserved device name, 'a<b.json' a forbidden
        # character, and trailing dots/spaces are stripped by Windows:
        # none names the regular shard file the registry records.
        for shard in ('research/s.json:stream', 'research/con.json',
                      'research/COM1.json', 'research/a<b.json',
                      'research/s.json.', 'research/s.json '):
            with self.subTest(shard=shard):
                self.refused(shard)

    def test_canonical_shard_still_reads(self):
        files = {REG: json.dumps({'schema_version': 1, 'windows': [],
                                   'shards': ['research/s.json']}),
                 'research/s.json': json.dumps(
                     {'schema_version': 1, 'windows': []})}
        self.assertEqual(collect(read_from(files)), [])


if __name__ == '__main__':
    unittest.main()
