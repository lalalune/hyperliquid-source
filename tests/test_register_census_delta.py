"""Delta windows must not overlap each other or survive in shards."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import register_census_delta


class RegisterCensusDeltaTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'research/byte-windows').mkdir(parents=True)
        self.packet = self.root / 'packet'
        self.packet.mkdir()
        (self.packet / 'census.json').write_text('{"records": []}')
        (self.packet / 'bodies.bin').write_bytes(b'x')
        self.old_root = register_census_delta.ROOT
        register_census_delta.ROOT = self.root
        self.addCleanup(setattr, register_census_delta, 'ROOT', self.old_root)

    def write_packet(self, windows, prefix='pkt-'):
        (self.packet / 'census.py').write_text(
            'WINDOW_PREFIX = %r\n'
            'def build_delta(records, bodies_sha, census_sha):\n'
            '    return {"windows": %r, "evidence_sha256": {}}\n'
            % (prefix, windows))

    def write_registry(self, windows, shards=()):
        (self.root / 'research/byte-windows.json').write_text(json.dumps(
            {'windows': windows, 'shards': list(shards), 'evidence_sha256': {}}))

    def test_delta_windows_overlapping_each_other_are_refused(self):
        self.write_registry([{'id': 'other', 'target': 'node115',
                              'start': 1000, 'end': 1100}])
        self.write_packet([
            {'id': 'pkt-a', 'target': 'node115', 'start': 100, 'end': 200},
            {'id': 'pkt-b', 'target': 'node115', 'start': 150, 'end': 250}])
        with self.assertRaisesRegex(SystemExit, 'overlaps delta window'):
            register_census_delta.register(self.packet)
        registry = json.loads(
            (self.root / 'research/byte-windows.json').read_text())
        self.assertEqual([w['id'] for w in registry['windows']], ['other'])

    def test_reregister_replaces_sharded_prefix_rows(self):
        shard = 'research/byte-windows/s1.json'
        (self.root / shard).write_text(json.dumps({'windows': [
            {'id': 'pkt-a', 'target': 'node115', 'start': 100, 'end': 200},
            {'id': 'other', 'target': 'node115', 'start': 1000, 'end': 1100}]}))
        self.write_registry([], [shard])
        self.write_packet([
            {'id': 'pkt-a', 'target': 'node115', 'start': 100, 'end': 200}])
        register_census_delta.register(self.packet)
        registry = json.loads(
            (self.root / 'research/byte-windows.json').read_text())
        sharded = json.loads((self.root / shard).read_text())
        ids = [w['id'] for w in registry['windows'] + sharded['windows']]
        self.assertEqual(sorted(ids), ['other', 'pkt-a'])

    def test_empty_prefix_refuses_instead_of_replacing_every_window(self):
        shard = 'research/byte-windows/s1.json'
        (self.root / shard).write_text(json.dumps({'windows': [
            {'id': 'sharded-other', 'target': 'node115',
             'start': 2000, 'end': 2100}]}))
        self.write_registry([{'id': 'other', 'target': 'node115',
                              'start': 1000, 'end': 1100}], [shard])
        self.write_packet([
            {'id': 'pkt-a', 'target': 'node115', 'start': 100, 'end': 200}],
            prefix='')
        with self.assertRaisesRegex(SystemExit, 'non-empty'):
            register_census_delta.register(self.packet)
        registry = json.loads(
            (self.root / 'research/byte-windows.json').read_text())
        sharded = json.loads((self.root / shard).read_text())
        ids = [w['id'] for w in registry['windows'] + sharded['windows']]
        self.assertEqual(sorted(ids), ['other', 'sharded-other'])


if __name__ == '__main__':
    unittest.main()
