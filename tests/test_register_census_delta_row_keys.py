"""A delta row key JSON cannot spell must not corrupt the registry.

The delta comes from packet code, not JSON, so a row can carry both 1 and
"1" (or True and "true"). json.dumps spells the non-string key as a second
copy of the string key, and registration used to write that duplicate-key
registry -- which the registry reader itself refuses -- instead of refusing
the delta before writing anything.
"""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import register_census_delta


class RegisterCensusDeltaRowKeyTests(unittest.TestCase):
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
        self.registry = self.root / 'research/byte-windows.json'
        self.registry.write_text(json.dumps(
            {'windows': [], 'shards': [], 'evidence_sha256': {}}))

    def write_packet(self, row):
        (self.packet / 'census.py').write_text(
            'WINDOW_PREFIX = "pkt-"\n'
            'def build_delta(records, bodies_sha, census_sha):\n'
            '    return {"windows": %r, "evidence_sha256": {}}\n' % [row])

    def row(self, **extra):
        return dict({'id': 'pkt-a', 'target': 'node115',
                     'start': 100, 'end': 200}, **extra)

    def test_int_key_beside_its_string_spelling_is_refused_unwritten(self):
        row = self.row()
        row[1] = 'int-key'
        row['1'] = 'str-key'
        self.write_packet(row)
        before = self.registry.read_bytes()
        with self.assertRaises(SystemExit):
            register_census_delta.register(self.packet)
        self.assertEqual(self.registry.read_bytes(), before)

    def test_nested_bool_key_beside_true_is_refused_unwritten(self):
        self.write_packet(self.row(meta={True: 'bool-key', 'true': 'str'}))
        before = self.registry.read_bytes()
        with self.assertRaises(SystemExit):
            register_census_delta.register(self.packet)
        self.assertEqual(self.registry.read_bytes(), before)

    def test_string_keys_still_register(self):
        self.write_packet(self.row(meta={'note': 'ok'}))
        register_census_delta.register(self.packet)
        windows = json.loads(self.registry.read_text())['windows']
        self.assertEqual([w['id'] for w in windows], ['pkt-a'])


if __name__ == '__main__':
    unittest.main()
