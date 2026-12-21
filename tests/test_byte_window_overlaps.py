"""An unreadable registry is an error, never a clean overlap report."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / 'tools/byte_window_overlaps.py'


class ByteWindowOverlapsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'research').mkdir()
        (self.root / 'research/byte-windows.json').write_text(
            json.dumps({'windows': []}))
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM='1')
        for args in (['init', '-q', '.'], ['add', '-A'],
                     ['-c', 'user.email=a@b', '-c', 'user.name=a',
                      'commit', '-qm', 'x']):
            subprocess.run(['git'] + args, cwd=self.root, env=env,
                           check=True, capture_output=True)

    def run_tool(self, *args):
        return subprocess.run([sys.executable, str(TOOL)] + list(args),
                              cwd=self.root, capture_output=True, text=True)

    def test_unknown_revision_is_not_a_clean_report(self):
        proc = self.run_tool('deadbeefdeadbeef')
        self.assertEqual(proc.returncode, 2)
        self.assertIn('unknown revision', proc.stderr)

    def test_valid_revision_and_worktree_still_report_clean(self):
        self.assertEqual(self.run_tool('HEAD').returncode, 0)
        self.assertEqual(self.run_tool().returncode, 0)

    def test_missing_worktree_registry_is_not_a_clean_report(self):
        (self.root / 'research/byte-windows.json').unlink()
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 2)
        self.assertIn('not readable', proc.stderr)

    def test_inverted_window_is_not_a_clean_report(self):
        (self.root / 'research/byte-windows.json').write_text(json.dumps(
            {'windows': [
                {'id': 'inv', 'target': 'node115',
                 'start': 0x2000, 'end': 0x1000},
                {'id': 'inside', 'target': 'node115',
                 'start': 0x1800, 'end': 0x1900},
            ]}))
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 2)
        self.assertIn('malformed range', proc.stderr)

    def test_empty_window_is_not_a_clean_report(self):
        (self.root / 'research/byte-windows.json').write_text(json.dumps(
            {'windows': [{'id': 'empty', 'target': 'node115',
                          'start': 0x1000, 'end': 0x1000}]}))
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 2)
        self.assertIn('malformed range', proc.stderr)

    def test_unlisted_shard_file_is_not_counted(self):
        # A stale shard the index no longer lists is not part of the
        # registry, so its windows must not report an overlap.
        (self.root / 'research/byte-windows.json').write_text(json.dumps(
            {'windows': [{'id': 'a', 'target': 'node115',
                          'start': 0x1000, 'end': 0x1100}],
             'shards': []}))
        shard_dir = self.root / 'research/byte-windows'
        shard_dir.mkdir()
        (shard_dir / 'stale.json').write_text(json.dumps(
            {'windows': [{'id': 'stale', 'target': 'node115',
                          'start': 0x1080, 'end': 0x1200}]}))
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_listed_shard_is_counted(self):
        shard = 'research/byte-windows/s1.json'
        (self.root / 'research/byte-windows').mkdir()
        (self.root / shard).write_text(json.dumps(
            {'windows': [{'id': 'b', 'target': 'node115',
                          'start': 0x1080, 'end': 0x1200}]}))
        (self.root / 'research/byte-windows.json').write_text(json.dumps(
            {'windows': [{'id': 'a', 'target': 'node115',
                          'start': 0x1000, 'end': 0x1100}],
             'shards': [shard]}))
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 1)
        self.assertIn('overlaps', proc.stdout)

    def test_data_window_overlap_is_counted(self):
        (self.root / 'research/byte-windows.json').write_text(json.dumps({
            'windows': [{'id': 'code', 'target': 'node115',
                         'start': 0x1000, 'end': 0x1100}]}))
        (self.root / 'research/data-windows.json').write_text(json.dumps({
            'data_windows': [{'id': 'data', 'target': 'node115',
                              'address': 0x1080, 'size': 0x80}]}))
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 1)
        self.assertIn('overlaps', proc.stdout)

    def test_malformed_data_window_is_not_a_clean_report(self):
        (self.root / 'research/data-windows.json').write_text(json.dumps({
            'data_windows': [{'id': 'empty', 'target': 'node115',
                              'address': 0x1000, 'size': 0}]}))
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, '')
        self.assertIn('data window empty has malformed address/size', proc.stderr)

    def test_malformed_registry_shape_is_not_a_clean_report(self):
        # A "windows" object (or a non-object index/record) used
        # to be read as no windows at all: empty output, exit 0,
        # the documented clean result, hiding every overlap.
        for payload in (
                {'windows': {'a': {'id': 'a', 'target': 'node115',
                                   'start': 0x1000, 'end': 0x1100}}},
                {'windows': 'a'},
                {'windows': [{'id': 'a', 'target': 'node115',
                              'start': 0x1000, 'end': 0x1100}],
                 'shards': 'research/byte-windows/s1.json'},
                {'windows': ['not-a-record']},
                {'windows': [{'target': 'node115',
                              'start': 0x1000, 'end': 0x1100}]},
                ['not-an-object']):
            (self.root / 'research/byte-windows.json').write_text(
                json.dumps(payload))
            proc = self.run_tool()
            self.assertEqual(proc.returncode, 2, payload)
            self.assertIn('byte_window_overlaps:', proc.stderr)

    def test_falsy_non_list_shard_shards_is_not_clean(self):
        # A shard may not list shards, but the truthiness check let
        # a falsy non-list ("shards": false/0/""/null/{}) through
        # as a clean report; the index path refuses that shape.
        shard = 'research/byte-windows/s1.json'
        (self.root / 'research/byte-windows').mkdir()
        (self.root / 'research/byte-windows.json').write_text(json.dumps(
            {'windows': [], 'shards': [shard]}))
        for bad in (False, 0, '', None, {}):
            (self.root / shard).write_text(json.dumps(
                {'windows': [], 'shards': bad}))
            proc = self.run_tool()
            self.assertEqual(proc.returncode, 2, bad)
            self.assertIn('only a registry index may list shards',
                          proc.stderr)
        # An absent or empty list stays a well-formed shard.
        for good in ({'windows': []}, {'windows': [], 'shards': []}):
            (self.root / shard).write_text(json.dumps(good))
            self.assertEqual(self.run_tool().returncode, 0, good)

    def test_malformed_data_windows_shape_is_not_clean(self):
        (self.root / 'research/data-windows.json').write_text(json.dumps(
            {'data_windows': {'data': {'id': 'data',
                                       'target': 'node115',
                                       'address': 0x1000, 'size': 0x80}}}))
        proc = self.run_tool()
        self.assertEqual(proc.returncode, 2)
        self.assertIn('"data_windows" is not a list', proc.stderr)


if __name__ == '__main__':
    unittest.main()
