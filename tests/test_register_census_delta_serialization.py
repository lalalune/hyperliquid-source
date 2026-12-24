"""Registration serializes every payload before writing any file.

register_census_delta promises a malformed delta is refused whole instead
of partially rewriting the registry, and byte_windows_io.replace_windows
already serializes all payloads first with allow_nan=False. The census
writer instead wrote replaced shards before encoding the index with the
default encoder, so a delta window carrying a non-finite float landed in
the index as the invalid JSON token NaN/Infinity that
byte_progress.load_registry refuses, and an unserializable value failed
only after earlier shards had already been rewritten.
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import register_census_delta


def window(wid, start, end):
    return {'id': wid, 'target': 'node115', 'start': start, 'end': end}


class RegisterCensusDeltaSerializationTests(unittest.TestCase):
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
        # A shard holding a stale prefix row: a registration that gets as
        # far as writing rewrites this shard before it writes the index.
        self.shard = 'research/byte-windows/s1.json'
        (self.root / self.shard).write_text(json.dumps({'windows': [
            window('pkt-old', 100, 200), window('other', 1000, 1100)]}))
        (self.root / 'research/byte-windows.json').write_text(json.dumps(
            {'windows': [], 'shards': [self.shard], 'evidence_sha256': {}}))
        self.index_bytes = (self.root / 'research/byte-windows.json').read_bytes()
        self.shard_bytes = (self.root / self.shard).read_bytes()

    def write_packet(self, extra_source):
        (self.packet / 'census.py').write_text(
            "WINDOW_PREFIX = 'pkt-'\n"
            'def build_delta(records, bodies_sha, census_sha):\n'
            '    row = {"id": "pkt-a", "target": "node115",'
            ' "start": 100, "end": 200, "extra": %s}\n'
            '    return {"windows": [row], "evidence_sha256": {}}\n'
            % extra_source)

    def assert_refused_whole(self, extra_source):
        self.write_packet(extra_source)
        with self.assertRaisesRegex(SystemExit, 'not JSON-serializable'):
            register_census_delta.register(self.packet)
        self.assertEqual(
            (self.root / 'research/byte-windows.json').read_bytes(),
            self.index_bytes)
        self.assertEqual((self.root / self.shard).read_bytes(),
                         self.shard_bytes)

    def test_non_finite_delta_value_is_refused_before_any_write(self):
        for extra in ("float('nan')", "float('inf')", "float('-inf')"):
            with self.subTest(extra=extra):
                self.assert_refused_whole(extra)

    def test_unserializable_delta_value_is_refused_before_any_write(self):
        for extra in ("{'x'}", "b'x'"):
            with self.subTest(extra=extra):
                self.assert_refused_whole(extra)

    def test_finite_delta_value_still_registers(self):
        self.write_packet('1.5')
        register_census_delta.register(self.packet)
        registry = json.loads(
            (self.root / 'research/byte-windows.json').read_text())
        self.assertEqual([w['id'] for w in registry['windows']], ['pkt-a'])
        self.assertEqual(registry['windows'][0]['extra'], 1.5)
        sharded = json.loads((self.root / self.shard).read_text())
        self.assertEqual([w['id'] for w in sharded['windows']], ['other'])


if __name__ == '__main__':
    unittest.main()
